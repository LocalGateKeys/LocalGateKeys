/// Field-level three-way merge of two concurrent live states (contract 2026-12-01, sections F4.3-F4.7): a line by
/// line port of desktop `localvault.sync.field_merge`. Pure: no I/O, no clocks. `Engine.merge` calls it only for two
/// live states of namespace `entry` or `item`; `tests/vectors/sync/field_merge.json` is the referee.
///
/// * `findBase`: the one live wrapper held at exactly `VersionVector.meet(va, vb)`; nil when the meet is empty, when
///   no candidate is at the meet, or when two different contents are (ambiguous).
/// * `fieldMerge`: the merged wrapper and whether a unit clashed, or nil when the three wrappers cannot be merged
///   unit by unit (today's rule applies then).
/// * `metadataMerge`: the reconciled wrapper of two versions that differ only in `updated_at` / `created_at`.
///
/// A unit is what merges as one value. A missing key (`nil` here, desktop `ABSENT`) differs from `null`; two values
/// are equal when their canonical JSON bytes are. A key the table does not list makes the three wrappers not
/// mergeable. See the desktop module for the unit table.
///
/// Strings: Swift `String ==` is canonical equivalence and Python's `==` is code point equality, so every comparison
/// of two strings taken from the data (ids, kinds, tags, row names, object keys) compares UTF-8 bytes here. A fixed
/// lower-case ASCII name (`"ns"`, `"label"`, ...) is canonically equivalent to no other string (no Unicode
/// singleton decomposes to a lower-case ASCII letter, digit or `_`), so plain `==`, `Set.contains` and dictionary
/// lookups by such a name match Python exactly. Three objects whose keys differ in code points but are equal as
/// Swift Strings are refused (not mergeable), since a Swift dictionary would fold them into one key.
public enum FieldMerge {
    /// Rows a merged `password_history` keeps (desktop `HISTORY_ROWS_KEPT`, `vault.PASSWORD_HISTORY_READ_LIMIT`).
    public static let historyRowsKept = 10

    static let wrapperKeys: Set<String> = ["ns", "schema", "updated_at", "record"]
    static let commonKeys: Set<String> = ["id", "kind", "created_at", "updated_at", "tags", "favorite"]
    static let entryScalars = ["label", "username", "password", "notes", "totp", "recovery_codes"]
    static let entryKeys: Set<String> = commonKeys.union(entryScalars)
        .union(["custom_fields", "password_history", "policy", "scope"])
    static let itemKeys: Set<String> = commonKeys.union(["title", "collection_ids", "payload"])
    static let scopeOwnUnits = ["ai_agents", "access"]
    /// Group units of typed item payloads (kind -> keys); a passkey's group is computed (every key but these).
    static let groups: [String: [String]] = [
        "card": ["number", "brand", "last4"],
        "bank_account": ["account_number", "number_format"],
        "ssh_key": ["private_key", "public_key", "passphrase", "fingerprint", "key_format"],
    ]
    static let passkeyOutsideGroup: Set<String> = ["notes", "template_id", "fields"]
    static let documentKind = "document"

    /// A field merge result: the merged wrapper and whether any unit clashed (a conflict copy is due).
    public struct Merged: Equatable, Sendable {
        public let wrapper: JSONValue
        public let clash: Bool
    }

    /// The three wrappers cannot be merged unit by unit: today's rule applies.
    struct NotMergeable: Error {}

    // MARK: values

    static func canon(_ v: JSONValue) throws -> [UInt8] { try CanonicalJSON.encode(v, dialect: .utf8) }

    /// Desktop `_eq`: two missing values are equal, a missing and a present one never; else canonical bytes.
    static func eq(_ a: JSONValue?, _ b: JSONValue?) throws -> Bool {
        switch (a, b) {
        case (nil, nil): return true
        case let (x?, y?): return try canon(x) == canon(y)
        default: return false
        }
    }

    static func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }

    /// The engine's rank value of an `updated_at`: an int in 0...2^53-1, else 0 (desktop `rank_value`).
    public static func rankValue(_ value: JSONValue?) -> Int64 {
        if case .int(let n)? = value, (0...VersionVector.maxCounter).contains(n) { return n }
        return 0
    }

    /// `vv` with zero entries dropped (desktop `canonical_vv`; key order is the encoder's concern).
    public static func canonicalVV(_ vv: [String: Int64]) -> [String: Int64] { vv.filter { $0.value != 0 } }

    /// The one live wrapper among `candidates` held at exactly `meet(va, vb)`, else nil (F4.3). A wrapper that is not
    /// an object is ignored. No candidate at the meet, an empty meet, or two different contents at the meet: no base.
    public static func findBase(_ candidates: [([String: Int64], JSONValue)]?, _ va: [String: Int64],
                                _ vb: [String: Int64]) -> JSONValue? {
        let m = VersionVector.meet(va, vb)
        if m.isEmpty { return nil }
        var found: [[UInt8]: JSONValue] = [:]
        for (vv, wrapper) in candidates ?? [] {
            guard case .object = wrapper else { continue }
            // Device ids are validated ASCII identifiers: dictionary equality is code point equality here.
            if canonicalVV(vv) != m { continue }
            guard let key = try? canon(wrapper) else { continue }
            found[key] = wrapper
            if found.count > 1 { return nil }
        }
        return found.count == 1 ? found.values.first : nil
    }

    // MARK: units

    private enum Kind { case scalar, set, rows, history }

    /// How a merged value goes back into the record (desktop `_Unit.where`).
    private enum Place {
        case record(String)
        case container(String, String)
        case scopeGroup
        case payloadGroup
        case file
    }

    private struct Unit {
        let name: String
        let kind: Kind
        let place: Place
        /// base, local, remote; nil = missing.
        let values: [JSONValue?]
    }

    private static func get(_ container: JSONValue?, _ key: String) -> JSONValue? {
        if case .object(let o)? = container { return o[key] }
        return nil
    }

    private static func sub(_ values: [JSONValue?], _ key: String) -> [JSONValue?] { values.map { get($0, key) } }

    private static func group(_ container: JSONValue?, _ keys: [String]) -> JSONValue? {
        guard case .object(let o)? = container else { return nil }
        var out: [String: JSONValue] = [:]
        for k in keys { if let v = o[k] { out[k] = v } }
        return out.isEmpty ? nil : .object(out)
    }

    private static func isObject(_ v: JSONValue?) -> Bool {
        if case .object? = v { return true }
        return false
    }

    /// Whether a container key is cut into units: no one of the three holds a non-object there.
    private static func objectMode(_ values: [JSONValue?]) -> Bool { values.allSatisfy { $0 == nil || isObject($0) } }

    /// The keys of the objects among `values`, in code point order; refused when two of them differ in code points
    /// but are equal Swift Strings (see the type comment).
    private static func keyUnion(_ values: [JSONValue?]) throws -> [String] {
        var byBytes: [[UInt8]: String] = [:]
        for v in values {
            if case .object(let o)? = v { for k in o.keys { byBytes[bytes(k)] = k } }
        }
        if Set(byBytes.values).count != byBytes.count { throw NotMergeable() }
        return byBytes.keys.sorted { $0.lexicographicallyPrecedes($1) }.map { byBytes[$0]! }
    }

    private static func units(_ wrappers: [[String: JSONValue]], _ records: [[String: JSONValue]], ns: String,
                              kind: String) throws -> [Unit] {
        let allowed = ns == "entry" ? entryKeys : itemKeys
        for record in records where !Set(record.keys).isSubset(of: allowed) { throw NotMergeable() }
        var units: [Unit] = []
        func add(_ name: String, _ kind: Kind, _ place: Place, _ values: [JSONValue?]) {
            units.append(Unit(name: name, kind: kind, place: place, values: values))
        }
        let rec: [JSONValue?] = records.map { JSONValue.object($0) }
        add("tags", .set, .record("tags"), sub(rec, "tags"))
        add("favorite", .scalar, .record("favorite"), sub(rec, "favorite"))
        if ns == "entry" {
            for key in entryScalars { add(key, .scalar, .record(key), sub(rec, key)) }
            add("custom_fields", .rows, .record("custom_fields"), sub(rec, "custom_fields"))
            add("password_history", .history, .record("password_history"), sub(rec, "password_history"))
            let policy = sub(rec, "policy")
            if objectMode(policy) {
                for key in try keyUnion(policy) { add("policy." + key, .scalar, .container("policy", key), sub(policy, key)) }
            } else {
                add("policy", .scalar, .record("policy"), policy)
            }
            let scope = sub(rec, "scope")
            if objectMode(scope) {
                _ = try keyUnion(scope)
                for key in scopeOwnUnits { add("scope." + key, .scalar, .container("scope", key), sub(scope, key)) }
                let rest: [JSONValue?] = scope.map { v in
                    guard case .object(let o)? = v else { return nil }
                    return group(v, o.keys.filter { !scopeOwnUnits.contains($0) })
                }
                add("scope.binding", .scalar, .scopeGroup, rest)
            } else {
                add("scope", .scalar, .record("scope"), scope)
            }
            return units
        }
        add("title", .scalar, .record("title"), sub(rec, "title"))
        add("collection_ids", .scalar, .record("collection_ids"), sub(rec, "collection_ids"))
        let payload = sub(rec, "payload")
        guard payload.allSatisfy(isObject) else { throw NotMergeable() }
        let keys = try keyUnion(payload)
        var grouped: [String] = []
        if let g = groups[kind] {
            grouped = g
        } else if kind == "passkey" {
            grouped = keys.filter { !passkeyOutsideGroup.contains($0) }
        }
        if !grouped.isEmpty {
            add("payload-group", .scalar, .payloadGroup, payload.map { group($0, grouped) })
        }
        if kind == documentKind {
            var files: [JSONValue?] = []
            for (w, p) in zip(wrappers, payload) {
                var o: [String: JSONValue] = [:]
                if let a = w["attachment"] { o["attachment"] = a }
                if let id = get(p, "attachment_id") { o["attachment_id"] = id }
                files.append(o.isEmpty ? nil : JSONValue.object(o))
            }
            add("file", .scalar, .file, files)
        }
        for key in keys {
            if grouped.contains(key) || (kind == documentKind && key == "attachment_id") { continue }
            add("payload." + key, key == "fields" ? .rows : .scalar, .container("payload", key), sub(payload, key))
        }
        return units
    }

    // MARK: merging one unit

    private struct Ctx {
        /// 1 = local, 2 = remote (an index into the values).
        let winner: Int
        var clash = false
        var historyDropped = false
        var loser: Int { winner == 1 ? 2 : 1 }
    }

    private static func scalar(_ v: [JSONValue?], _ ctx: inout Ctx) throws -> JSONValue? {
        let (base, loc, rem) = (v[0], v[1], v[2])
        if try eq(loc, rem) { return loc }
        if try eq(loc, base) { return rem }
        if try eq(rem, base) { return loc }
        ctx.clash = true
        return v[ctx.winner]
    }

    /// The strings of a list of strings ([] when missing), nil when it is not one.
    private static func strings(_ v: JSONValue?) -> [String]? {
        guard let v else { return [] }
        guard case .array(let a) = v else { return nil }
        var out: [String] = []
        for x in a {
            guard case .string(let s) = x else { return nil }
            out.append(s)
        }
        return out
    }

    private static func stringSet(_ v: JSONValue?) -> Bool {
        guard let list = strings(v) else { return false }
        return Set(list.map(bytes)).count == list.count
    }

    private static func mergeSet(_ v: [JSONValue?], _ ctx: inout Ctx) throws -> JSONValue? {
        guard v.allSatisfy(stringSet) else { return try scalar(v, &ctx) }
        let lists = v.map { strings($0) ?? [] }
        let base = Set(lists[0].map(bytes)), loc = Set(lists[1].map(bytes)), rem = Set(lists[2].map(bytes))
        let kept = loc.union(rem).filter { (loc.contains($0) && rem.contains($0)) || !base.contains($0) }
        let win = lists[ctx.winner], lose = lists[ctx.loser]
        let winKeys = Set(win.map(bytes))
        var out = win.filter { kept.contains(bytes($0)) }
        out += lose.filter { kept.contains(bytes($0)) && !winKeys.contains(bytes($0)) }
        if out.isEmpty && v[ctx.winner] == nil { return nil }
        return .array(out.map { JSONValue.string($0) })
    }

    /// Rows with a text `name`, all names distinct ([] when missing); nil when it is not such a list.
    private static func namedRows(_ v: JSONValue?) -> [(name: [UInt8], row: JSONValue)]? {
        guard let v else { return [] }
        guard case .array(let a) = v else { return nil }
        var out: [(name: [UInt8], row: JSONValue)] = []
        var seen = Set<[UInt8]>()
        for row in a {
            guard case .object(let o) = row, case .string(let n)? = o["name"] else { return nil }
            guard seen.insert(bytes(n)).inserted else { return nil }
            out.append((name: bytes(n), row: row))
        }
        return out
    }

    private static func rows(_ v: [JSONValue?], _ ctx: inout Ctx) throws -> JSONValue? {
        var sides: [[(name: [UInt8], row: JSONValue)]] = []
        for x in v {
            guard let parsed = namedRows(x) else { return try scalar(v, &ctx) }
            sides.append(parsed)
        }
        var byName: [[[UInt8]: JSONValue]] = []
        for side in sides {
            var d: [[UInt8]: JSONValue] = [:]
            for r in side { d[r.name] = r.row }
            byName.append(d)
        }
        var names = Set<[UInt8]>()
        for d in byName { names.formUnion(d.keys) }
        var merged: [[UInt8]: JSONValue] = [:]
        for n in names.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            if let m = try scalar([byName[0][n], byName[1][n], byName[2][n]], &ctx) { merged[n] = m }
        }
        var order = sides[ctx.winner].map(\.name)
        let inOrder = Set(order)
        order += sides[ctx.loser].map(\.name).filter { !inOrder.contains($0) }
        let out = order.compactMap { merged[$0] }
        if out.isEmpty && v[ctx.winner] == nil { return nil }
        return .array(out)
    }

    private struct HistoryRow {
        let key: [UInt8]
        let row: JSONValue
        let changed: Int64
    }

    /// Object rows with distinct canonical bytes ([] when missing); nil when it is not such a list.
    private static func historyRows(_ v: JSONValue?) -> [HistoryRow]? {
        guard let v else { return [] }
        guard case .array(let a) = v else { return nil }
        var out: [HistoryRow] = []
        var seen = Set<[UInt8]>()
        for row in a {
            guard case .object(let o) = row, let key = try? canon(row) else { return nil }
            guard seen.insert(key).inserted else { return nil }
            var changed: Int64 = 0
            if case .int(let n)? = o["changed_at"] { changed = n }
            out.append(HistoryRow(key: key, row: row, changed: changed))
        }
        return out
    }

    private static func history(_ v: [JSONValue?], _ ctx: inout Ctx) throws -> JSONValue? {
        var sides: [[HistoryRow]] = []
        for x in v {
            guard let parsed = historyRows(x) else { return try scalar(v, &ctx) }
            sides.append(parsed)
        }
        let base = Set(sides[0].map(\.key)), loc = Set(sides[1].map(\.key)), rem = Set(sides[2].map(\.key))
        var union: [[UInt8]: HistoryRow] = [:]
        for r in sides[1] + sides[2] { union[r.key] = r }
        var kept = union.values.filter { (loc.contains($0.key) && rem.contains($0.key)) || !base.contains($0.key) }
        // Newest first (a missing or non-int changed_at counts as 0), then by canonical bytes.
        kept.sort { $0.changed != $1.changed ? $0.changed > $1.changed : $0.key.lexicographicallyPrecedes($1.key) }
        if kept.count > historyRowsKept {
            ctx.historyDropped = true
            kept = Array(kept.prefix(historyRowsKept))
        }
        if kept.isEmpty && v[ctx.winner] == nil { return nil }
        return .array(kept.map(\.row))
    }

    private static func mergeUnit(_ unit: Unit, _ ctx: inout Ctx) throws -> JSONValue? {
        switch unit.kind {
        case .scalar: return try scalar(unit.values, &ctx)
        case .set: return try mergeSet(unit.values, &ctx)
        case .rows: return try rows(unit.values, &ctx)
        case .history: return try history(unit.values, &ctx)
        }
    }

    // MARK: the merge

    private static func side(_ wrapper: JSONValue?, _ ns: String) -> [String: JSONValue]? {
        guard case .object(let w)? = wrapper, w["ns"] == .string(ns), case .object? = w["record"] else { return nil }
        return w
    }

    private static func recordOf(_ wrapper: [String: JSONValue]) -> [String: JSONValue] {
        if case .object(let r)? = wrapper["record"] { return r }
        return [:]
    }

    private static func schemaOK(_ wrapper: [String: JSONValue]) -> Bool {
        wrapper["schema"] == .int(1) || wrapper["schema"] == .int(2)
    }

    private static func metadata(_ l: [String: JSONValue], _ r: [String: JSONValue], _ w: [String: JSONValue],
                                 _ key: String, _ pick: (Int64, Int64) -> Int64) -> JSONValue? {
        if case .int(let a)? = l[key], case .int(let b)? = r[key] { return .int(pick(a, b)) }
        return w[key]
    }

    /// Three-way merge of `local` and `remote` over `base` (F4.4-F4.6); nil when not mergeable. `winner` is the rank
    /// winner's wrapper and must be `local` or `remote` (equal canonical bytes).
    public static func fieldMerge(base: JSONValue?, local: JSONValue?, remote: JSONValue?,
                                  winner: JSONValue?) -> Merged? {
        do { return try merge(base, local, remote, winner) } catch { return nil }
    }

    private static func merge(_ base: JSONValue?, _ local: JSONValue?, _ remote: JSONValue?,
                              _ winner: JSONValue?) throws -> Merged? {
        guard case .object(let l)? = local, case .string(let ns)? = l["ns"], ns == "entry" || ns == "item" else { return nil }
        guard let b = side(base, ns), let lo = side(local, ns), let r = side(remote, ns) else { return nil }
        let wrappers = [b, lo, r]
        let records = wrappers.map(recordOf)
        guard case .string(let itemID)? = records[1]["id"], case .string(let kind)? = records[1]["kind"] else { return nil }
        for record in records {
            guard case .string(let i)? = record["id"], bytes(i) == bytes(itemID),
                  case .string(let k)? = record["kind"], bytes(k) == bytes(kind) else { return nil }
        }
        let allowedWrapper = ns == "item" && kind == documentKind ? wrapperKeys.union(["attachment"]) : wrapperKeys
        for w in wrappers {
            let keys = Set(w.keys)
            guard wrapperKeys.isSubset(of: keys), keys.isSubset(of: allowedWrapper) else { return nil }
        }
        guard schemaOK(lo), schemaOK(r) else { return nil }
        guard let winner else { return nil }
        let winBytes = try canon(winner)
        let localBytes = try canon(.object(lo))
        let remoteBytes = try canon(.object(r))
        let winIndex: Int
        if winBytes == localBytes {
            winIndex = 1
        } else if winBytes == remoteBytes {
            winIndex = 2
        } else {
            return nil
        }
        let all = try units(wrappers, records, ns: ns, kind: kind)
        var ctx = Ctx(winner: winIndex)
        var merged: [(Unit, JSONValue?)] = []
        for unit in all { merged.append((unit, try mergeUnit(unit, &ctx))) }
        if ctx.historyDropped && !ctx.clash { return nil }
        let wRec = records[winIndex]
        var record: [String: JSONValue] = ["id": .string(itemID), "kind": .string(kind)]
        if let v = metadata(records[1], records[2], wRec, "created_at", { Swift.min($0, $1) }) { record["created_at"] = v }
        if let v = metadata(records[1], records[2], wRec, "updated_at", { Swift.max($0, $1) }) { record["updated_at"] = v }
        var containers: [String: [String: JSONValue]] = [:]
        for name in ["policy", "scope", "payload"] {
            if case .object? = wRec[name], !merged.contains(where: { $0.0.name == name }) { containers[name] = [:] }
        }
        var attachment: JSONValue?
        for (unit, value) in merged {
            guard let value else { continue }
            switch unit.place {
            case .record(let key):
                record[key] = value
            case .container(let name, let key):
                containers[name, default: [:]][key] = value
            case .scopeGroup, .payloadGroup:
                guard case .object(let g) = value else { throw NotMergeable() }
                let name: String
                if case .scopeGroup = unit.place { name = "scope" } else { name = "payload" }
                for (k, x) in g { containers[name, default: [:]][k] = x }
            case .file:
                guard case .object(let f) = value else { throw NotMergeable() }
                if let id = f["attachment_id"] { containers["payload", default: [:]]["attachment_id"] = id }
                if let a = f["attachment"] { attachment = a }
            }
        }
        for (name, container) in containers { record[name] = .object(container) }
        var schema: Int64 = 1
        if ns == "item", kind != "note", case .object(let p)? = record["payload"], case .array(let fields)? = p["fields"],
           !fields.isEmpty {
            schema = 2
        }
        var wrapper: [String: JSONValue] = ["ns": .string(ns), "schema": .int(schema),
                                            "updated_at": .int(rankValue(record["updated_at"])),
                                            "record": .object(record)]
        if let attachment { wrapper["attachment"] = attachment }
        return Merged(wrapper: .object(wrapper), clash: ctx.clash)
    }

    private static func stripped(_ wrapper: [String: JSONValue]) -> JSONValue {
        var out = wrapper
        out["updated_at"] = nil
        if case .object(var record)? = wrapper["record"] {
            record["updated_at"] = nil
            record["created_at"] = nil
            out["record"] = .object(record)
        }
        return .object(out)
    }

    /// F4.7: two versions that differ only in timestamps; the winner's wrapper with the earlier `created_at`. Nil when
    /// anything else differs. `winner` is the rank winner's wrapper (`local` or `remote`).
    public static func metadataMerge(local: JSONValue?, remote: JSONValue?, winner: JSONValue?) -> JSONValue? {
        guard case .object(let l)? = local, case .object(let r)? = remote, case .object(var out)? = winner else { return nil }
        guard let a = try? canon(stripped(l)), let b = try? canon(stripped(r)), a == b else { return nil }
        if case .object(let lr)? = l["record"], case .object(let rr)? = r["record"], case .object(var record)? = out["record"],
           case .int(let lv)? = lr["created_at"], case .int(let rv)? = rr["created_at"] {
            record["created_at"] = .int(Swift.min(lv, rv))
            out["record"] = .object(record)
        }
        return .object(out)
    }
}
