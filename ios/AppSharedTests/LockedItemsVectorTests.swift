import XCTest
import LGKCore
@testable import AppShared

/// Items waiting for Pro against the shared vectors `tests/vectors/locked_items/gate.json` (written by
/// `scripts/make_locked_items_vectors.py` from Windows `locked_items.py`; Kotlin reads the same file). Contract
/// 2026-12-01 "free-import-locked-items", L1, L2 and L5.
final class LockedItemsVectorTests: XCTestCase {
    private static func vectors() throws -> [String: JSONValue] {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("tests/vectors/locked_items/gate.json")
        let data = try Data(contentsOf: url)
        let value = try CanonicalJSON.parse([UInt8](data))
        return LockedVector.object(value)
    }

    func test_constants() throws {
        let v = try Self.vectors()
        XCTAssertEqual(LockedVector.int(v["free_limit"]), ItemLimit.freeItems)
        XCTAssertEqual(LockedVector.int(v["schema"]), LockedItemsList.schema)
        XCTAssertEqual(LockedVector.int(v["max_id_length"]), LockedItemsList.maxIDLength)
        XCTAssertEqual(LockedVector.int(v["max_ids"]), LockedItemsList.maxIDs)
    }

    func test_parse() throws {
        let cases = LockedVector.array(try Self.vectors()["parse"])
        XCTAssertGreaterThan(cases.count, 30)
        for c in cases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let want = LockedVector.strings(o["ids"])
            var raw: JSONValue? = o["raw"]
            if raw == JSONValue.null { raw = nil }
            XCTAssertEqual(LockedItemsList.parse(raw), want, name)
            // The local data file is read with JSONDecoder, which cannot tell a schema token `1.0` from `1`.
            guard let stored = raw, !name.contains("1.0") else { continue }
            let bytes = try CanonicalJSON.encode(stored, dialect: .utf8)
            let decoded = try JSONDecoder().decode(LockedItemsList.self, from: Data(bytes))
            XCTAssertEqual(decoded.ids, want, "JSONDecoder: " + name)
        }
    }

    func test_parse_sized() throws {
        let sectionCases = LockedVector.array(try Self.vectors()["parse_sized"])
        XCTAssertFalse(sectionCases.isEmpty, "vector section parse_sized is missing or empty")
        for c in sectionCases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let count = LockedVector.int(o["count"])
            var ids: [String] = []
            ids.reserveCapacity(count)
            for i in 0..<count { ids.append("id-\(i)") }
            if LockedVector.bool(o["last_repeats_first"]), !ids.isEmpty { ids[ids.count - 1] = "id-0" }
            let raw = JSONValue.object(["schema": .int(1), "ids": .array(ids.map { JSONValue.string($0) })])
            let got = LockedItemsList.parse(raw)
            XCTAssertEqual(got.count, LockedVector.int(o["ids_count"]), name)
            XCTAssertEqual(got.first, LockedVector.string(o["first"]), name)
            XCTAssertEqual(got.last, LockedVector.string(o["last"]), name)
        }
    }

    /// The writer: the stored form matches; ids the reader would refuse are never written (Swift leaves them out
    /// instead of refusing the whole local data; an item id is never empty or longer than 128).
    func test_dump() throws {
        let sectionCases = LockedVector.array(try Self.vectors()["dump"])
        XCTAssertFalse(sectionCases.isEmpty, "vector section dump is missing or empty")
        for c in sectionCases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let ids = LockedVector.strings(o["ids"])
            let list = LockedItemsList(ids: ids)
            if LockedVector.bool(o["error"]) {
                XCTAssertNil(LockedItemsList.validated(ids), name)
                XCTAssertTrue(list.ids.allSatisfy { LockedItemsList.isValidID($0) }, name)
                continue
            }
            XCTAssertEqual(list.jsonValue, o["raw"], name)
            XCTAssertEqual(LockedItemsList.parse(list.jsonValue), LockedVector.strings(LockedVector.object(o["raw"])["ids"]), name)
            let encoded = try JSONEncoder().encode(list)
            let back = try CanonicalJSON.parse([UInt8](encoded))
            XCTAssertEqual(back, o["raw"], "JSONEncoder: " + name)
        }
    }

    func test_prune() throws {
        let sectionCases = LockedVector.array(try Self.vectors()["prune"])
        XCTAssertFalse(sectionCases.isEmpty, "vector section prune is missing or empty")
        for c in sectionCases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let list = LockedItemsList(ids: LockedVector.strings(o["locked"]))
            XCTAssertEqual(list.keeping(Set(LockedVector.strings(o["known"]))).ids, LockedVector.strings(o["expect"]), name)
        }
    }

    func test_cases() throws {
        let cases = LockedVector.array(try Self.vectors()["cases"])
        XCTAssertGreaterThan(cases.count, 10)
        for c in cases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let isPro = LockedVector.bool(o["is_pro"])
            let offset = LockedVector.int(o["offset"])
            let live = Set(LockedVector.strings(o["live"]))
            let locked = Set(LockedVector.strings(o["locked"]))
            XCTAssertEqual(LockedItems.usable(live: live, locked: locked, offset: offset), LockedVector.int(o["usable"]), name)
            for (n, want) in LockedVector.bools(o["may_add"]) {
                let got = LockedItems.mayAdd(Int(n) ?? -1, live: live, locked: locked, isPro: isPro, offset: offset)
                XCTAssertEqual(got, want, name + " may_add " + n)
            }
            for (id, want) in LockedVector.bools(o["may_use"]) {
                XCTAssertEqual(LockedItems.mayUse(id, locked: locked, isPro: isPro), want, name + " may_use " + id)
            }
            for (id, want) in LockedVector.bools(o["may_unlock"]) {
                let got = LockedItems.mayUnlockIntoFreePlace(id, live: live, locked: locked, isPro: isPro, offset: offset)
                XCTAssertEqual(got, want, name + " may_unlock " + id)
            }
            for (id, want) in LockedVector.bools(o["may_restore"]) {
                let got = locked.contains(id) || LockedItems.mayAdd(1, live: live, locked: locked, isPro: isPro, offset: offset)
                XCTAssertEqual(got, want, name + " may_restore " + id)
                // The phones' gate on a real snapshot (no other vaults there).
                if offset == 0 {
                    let snap = LockedVector.snapshot(live: live)
                    XCTAssertEqual(ItemLimit.allowsRestore(of: id, snapshot: snap, isPro: isPro, locked: locked), want,
                                   name + " allowsRestore " + id)
                }
            }
            if offset == 0 {
                let snap = LockedVector.snapshot(live: live)
                XCTAssertEqual(ItemLimit.usableCount(snap, locked: locked), LockedVector.int(o["usable"]), name)
                XCTAssertEqual(ItemLimit.freePlaces(snap, isPro: isPro, locked: locked),
                               isPro ? nil : max(0, ItemLimit.freeItems - LockedVector.int(o["usable"])), name)
            }
        }
    }

    func test_unlock_sequence() throws {
        let u = LockedVector.object(try Self.vectors()["unlock_sequence"])
        let isPro = LockedVector.bool(u["is_pro"])
        let live = Set(LockedVector.strings(u["live"]))
        var locked = LockedItemsList(ids: LockedVector.strings(u["locked"]))
        let steps = LockedVector.array(u["steps"])
        XCTAssertFalse(steps.isEmpty)
        for step in steps {
            let s = LockedVector.object(step)
            let id = LockedVector.string(s["unlock"]) ?? ""
            let ok = LockedItems.mayUnlockIntoFreePlace(id, live: live, locked: locked.idSet, isPro: isPro)
            XCTAssertEqual(ok, LockedVector.bool(s["ok"]), id)
            if ok { locked = locked.removing([id]) }
            XCTAssertEqual(locked.ids, LockedVector.strings(s["locked_after"]), id)
            XCTAssertEqual(LockedItems.usable(live: live, locked: locked.idSet), LockedVector.int(s["usable_after"]), id)
        }
    }

    func test_arrivals() throws {
        let sectionCases = LockedVector.array(try Self.vectors()["arrivals"])
        XCTAssertFalse(sectionCases.isEmpty, "vector section arrivals is missing or empty")
        for c in sectionCases {
            let o = LockedVector.object(c)
            let name = LockedVector.string(o["name"]) ?? "?"
            let costs = LockedVector.array(o["costs"]).map { LockedVector.int($0) }
            let got = LockedItems.placeArrivals(costs: costs, usable: LockedVector.int(o["usable"]),
                                                isPro: LockedVector.bool(o["is_pro"]))
            XCTAssertEqual(got.map { $0.rawValue }, LockedVector.strings(o["expect"]), name)
        }
    }

    func test_sequences() throws {
        let sequences = LockedVector.array(try Self.vectors()["sequences"])
        XCTAssertFalse(sequences.isEmpty)
        for sequence in sequences {
            let o = LockedVector.object(sequence)
            let name = LockedVector.string(o["name"]) ?? "?"
            var state = LockedVector.State(LockedVector.object(o["start"]))
            for (n, step) in LockedVector.array(o["steps"]).enumerated() {
                let s = LockedVector.object(step)
                let label = name + " step \(n) " + (LockedVector.string(s["op"]) ?? "?")
                let result = state.apply(s)
                let expect = LockedVector.object(s["expect"])
                XCTAssertEqual(state.locked.ids, LockedVector.strings(expect["locked_after"]), label)
                XCTAssertEqual(state.usable, LockedVector.int(expect["usable_after"]), label)
                if let ok = expect["ok"] {
                    XCTAssertEqual(result.ok, LockedVector.bool(ok), label)
                }
                if let placements = expect["placements"] {
                    XCTAssertEqual(result.placements.map { $0.rawValue }, LockedVector.strings(placements), label)
                }
                for (id, want) in LockedVector.bools(expect["may_use"]) {
                    XCTAssertEqual(LockedItems.mayUse(id, locked: state.locked.idSet, isPro: state.isPro), want,
                                   label + " may_use " + id)
                }
            }
        }
    }

    /// An extra key voids the stored list on both readers (the vectors' "extra key" case, through the local data).
    func test_local_data_reads_the_list_strictly() throws {
        let good: [String: Any] = ["schema": 1, "ids": ["a", "b", "a"]]
        XCTAssertEqual(try Self.localData(lockedItems: good).lockedItems.ids, ["a", "b"])
        let extra: [String: Any] = ["schema": 1, "ids": ["a"], "note": "x"]
        XCTAssertEqual(try Self.localData(lockedItems: extra).lockedItems.ids, [])
        let future: [String: Any] = ["schema": 2, "ids": ["a"]]
        XCTAssertEqual(try Self.localData(lockedItems: future).lockedItems.ids, [])
        let mixed: [Any] = ["a", 5]
        let notStrings: [String: Any] = ["schema": 1, "ids": mixed]
        XCTAssertEqual(try Self.localData(lockedItems: notStrings).lockedItems.ids, [])
        XCTAssertEqual(try Self.localData(lockedItems: "a").lockedItems.ids, [])
        XCTAssertEqual(try Self.localData(lockedItems: nil).lockedItems.ids, [], "files from older builds have none")
    }

    /// The local data round trip keeps the list; it is written as `locked_items`.
    func test_local_data_round_trip() throws {
        let data = LocalData(lockedItems: LockedItemsList(ids: ["w1", "w2"]))
        let bytes = try JSONEncoder().encode(data)
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: bytes).lockedItems.ids, ["w1", "w2"])
        let top = try XCTUnwrap(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let stored = try XCTUnwrap(top["locked_items"] as? [String: Any])
        XCTAssertEqual(stored["ids"] as? [String], ["w1", "w2"])
        XCTAssertEqual(stored["schema"] as? Int, 1)
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: JSONEncoder().encode(LocalData())).lockedItems.ids, [])
    }

    /// A default local data file with `locked_items` set to `value` (removed when nil), read back.
    private static func localData(lockedItems value: Any?) throws -> LocalData {
        let bytes = try JSONEncoder().encode(LocalData())
        var top = try XCTUnwrap(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        top["locked_items"] = value
        let patched = try JSONSerialization.data(withJSONObject: top)
        return try JSONDecoder().decode(LocalData.self, from: patched)
    }
}

/// Reading the vector file and replaying its lifecycle steps.
enum LockedVector {
    static func object(_ v: JSONValue?) -> [String: JSONValue] {
        if case .object(let o)? = v { return o }
        return [:]
    }

    static func array(_ v: JSONValue?) -> [JSONValue] {
        if case .array(let a)? = v { return a }
        return []
    }

    static func string(_ v: JSONValue?) -> String? {
        if case .string(let s)? = v { return s }
        return nil
    }

    static func int(_ v: JSONValue?) -> Int {
        if case .int(let n)? = v { return Int(n) }
        return -1
    }

    static func bool(_ v: JSONValue?) -> Bool {
        if case .bool(let b)? = v { return b }
        return false
    }

    static func strings(_ v: JSONValue?) -> [String] {
        var out: [String] = []
        for item in array(v) {
            if let s = string(item) { out.append(s) }
        }
        return out
    }

    static func bools(_ v: JSONValue?) -> [(String, Bool)] {
        var out: [(String, Bool)] = []
        for (key, value) in object(v) { out.append((key, bool(value))) }
        return out.sorted { $0.0 < $1.0 }
    }

    /// A store holding one live login per id.
    static func snapshot(live: Set<String>) -> StoreSnapshot {
        var records: [String: JSONValue] = [:]
        for id in live {
            records[id] = Wrapper.make(ns: .entry, record: .object([
                "id": .string(id), "kind": .string("web"), "label": .string(id), "username": .string("u"),
                "password": .string("p"), "scope": .object(["origin": .string("https://example.com")]),
                "updated_at": .int(1),
            ]))
        }
        return StoreSnapshot(records: records, revision: 1)
    }

    struct StepResult {
        var ok = true
        var placements: [LockedItems.Place] = []
    }

    /// The README's lifecycle state and ops.
    struct State {
        var isPro: Bool
        var offset: Int
        var live: [String]
        var trash: [String]
        var locked: LockedItemsList

        init(_ start: [String: JSONValue]) {
            isPro = LockedVector.bool(start["is_pro"])
            offset = max(0, LockedVector.int(start["offset"]))
            live = LockedVector.strings(start["live"])
            trash = LockedVector.strings(start["trash"])
            locked = LockedItemsList(ids: LockedVector.strings(start["locked"]))
        }

        var usable: Int { LockedItems.usable(live: Set(live), locked: locked.idSet, offset: offset) }

        func mayAdd(_ n: Int) -> Bool {
            LockedItems.mayAdd(n, live: Set(live), locked: locked.idSet, isPro: isPro, offset: offset)
        }

        mutating func apply(_ step: [String: JSONValue]) -> StepResult {
            var result = StepResult()
            let id = LockedVector.string(step["id"]) ?? ""
            switch LockedVector.string(step["op"]) ?? "" {
            case "import":
                var news: [[String]] = []
                for row in LockedVector.array(step["rows"]) {
                    news.append(LockedVector.strings(LockedVector.object(row)["new"]))
                }
                result.placements = LockedItems.placeArrivals(costs: news.map { $0.count }, usable: usable, isPro: isPro)
                var waiting: [String] = []
                for (i, ids) in news.enumerated() where result.placements[i] == .locked {
                    waiting.append(contentsOf: ids)
                }
                locked = locked.adding(waiting)
                for ids in news {
                    for newID in ids where !live.contains(newID) { live.append(newID) }
                }
            case "add":
                result.ok = mayAdd(1)
                if result.ok { live.append(id) }
            case "delete":
                live.removeAll { $0 == id }
                trash.append(id)
            case "restore":
                result.ok = locked.contains(id) || mayAdd(1)
                if result.ok {
                    trash.removeAll { $0 == id }
                    live.append(id)
                }
            case "purge":
                trash.removeAll { $0 == id }
                locked = locked.keeping(Set(live).union(trash))
            case "unlock":
                result.ok = LockedItems.mayUnlockIntoFreePlace(id, live: Set(live), locked: locked.idSet, isPro: isPro,
                                                               offset: offset)
                if result.ok { locked = locked.removing([id]) }
            case "undo_import":
                let gone = Set(LockedVector.strings(step["ids"]))
                live.removeAll { gone.contains($0) }
                trash.removeAll { gone.contains($0) }
                locked = locked.removing(gone)
            case "pro_seen":
                isPro = true
                locked = LockedItemsList()
            case "pro_lost":
                isPro = false
            default:
                XCTFail("unknown op \(String(describing: step["op"]))")
            }
            return result
        }
    }
}
