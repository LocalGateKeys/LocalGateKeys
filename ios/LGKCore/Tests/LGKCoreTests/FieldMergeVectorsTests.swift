import XCTest
@testable import LGKCore

/// The field-merge vectors (`tests/vectors/sync/field_merge.json`, contract 2026-12-01 F8), run as the desktop's
/// `tests/test_field_merge_vectors.py` runs them: every case on this device, every case on device B with local and
/// remote swapped (same content, same copies), and every case without bases (today's rule).
final class FieldMergeVectorsTests: XCTestCase {
    typealias M = MergeVectors

    static func doc() throws -> [String: JSONValue] {
        guard case .object(let o) = try CanonicalJSON.parse(Array(Vectors.data("field_merge.json"))) else {
            throw JSONError.syntax
        }
        return o
    }

    static func cases() throws -> [[String: JSONValue]] { M.arr(try doc()["cases"]).map { M.obj($0) } }

    static func canon(_ v: JSONValue?) throws -> [UInt8]? {
        guard let v else { return nil }
        return try CanonicalJSON.encode(v, dialect: .utf8)
    }

    /// One state as the vector writes it: id, vector, tombstone fields and the canonical bytes of the item.
    static func plain(_ s: ItemState) throws -> String {
        let item = try canon(s.item).map { String(decoding: $0, as: UTF8.self) } ?? "null"
        let vv = s.vv.keys.sorted().map { "\($0)=\(s.vv[$0]!)" }.joined(separator: ",")
        var at = "null"
        if let d = s.deletedAt { at = String(d) }
        return "\(s.itemID)|\(vv)|\(s.deleted)|\(at)|\(item)"
    }

    static func run(_ c: [String: JSONValue], device: String, swap: Bool = false) throws -> MergeOutcome {
        var local = try M.state(c["local"]!), remote = try M.state(c["remote"]!)
        if swap { (local, remote) = (remote, local) }
        var bases: Engine.BaseCandidates?
        if case .array(let rows)? = c["base"] {
            bases = [local.itemID: try rows.map { row -> ([String: Int64], JSONValue) in
                let o = M.obj(row)
                var vv: [String: Int64] = [:]
                for (k, v) in M.obj(o["vv"]) { if case .int(let n) = v { vv[k] = n } }
                return (vv, o["item"]!)
            }]
        }
        let accept: Bool
        if case .bool(let b)? = c["accept"] { accept = b } else { accept = true }
        return try Engine.merge(local: [local.itemID: local], remote: [remote], bases: bases, deviceID: device,
                                accept: { _ in accept })
    }

    func test_file_shape() throws {
        let doc = try Self.doc()
        XCTAssertEqual(Set(doc.keys), ["description", "device_id", "cases"])
        let names = try Self.cases().compactMap { M.str($0["name"]) }
        XCTAssertEqual(names.count, 29)
        XCTAssertEqual(Set(names).count, 29)
    }

    func test_every_case() throws {
        let device = M.str(try Self.doc()["device_id"])!
        for c in try Self.cases() {
            let name = M.str(c["name"]) ?? "?"
            let out = try Self.run(c, device: device)
            let exp = M.obj(c["expected"])
            for (key, got) in [("upserts", out.upserts), ("deletes", out.deletes), ("copies", out.copies)] {
                let want = try M.arr(exp[key]).map { try Self.plain(try M.state($0)) }
                XCTAssertEqual(try got.map(Self.plain), want, "\(name) \(key)")
            }
            XCTAssertEqual(exp["conflicts"], .int(Int64(out.conflicts.count)), name)
            XCTAssertEqual(exp["merged"], .int(Int64(out.merged.count)), name)
            XCTAssertFalse(!out.conflicts.isEmpty && !out.merged.isEmpty, name)
        }
    }

    func test_symmetric_on_the_other_device() throws {
        let device = M.str(try Self.doc()["device_id"])!
        var checked = 0
        for c in try Self.cases() {
            let name = M.str(c["name"]) ?? "?"
            let l = M.obj(c["local"]), r = M.obj(c["remote"])
            // Equal vectors and tombstones are not symmetric by design (nothing to write on one side).
            if l["vv"] == r["vv"] || l["deleted"] == .bool(true) || r["deleted"] == .bool(true) { continue }
            let mine = try Self.run(c, device: device)
            let theirs = try Self.run(c, device: EngineTests.B, swap: true)
            let finalA = mine.upserts.first?.item ?? l["item"]
            let finalB = theirs.upserts.first?.item ?? r["item"]
            XCTAssertEqual(try Self.canon(finalA), try Self.canon(finalB), name)
            var copiesA: [String: [UInt8]] = [:], copiesB: [String: [UInt8]] = [:]
            for s in mine.copies { copiesA[s.itemID] = try Self.canon(s.item) }
            for s in theirs.copies { copiesB[s.itemID] = try Self.canon(s.item) }
            XCTAssertEqual(copiesA, copiesB, name)
            XCTAssertEqual(mine.merged.count, theirs.merged.count, name)
            XCTAssertEqual(mine.conflicts.count, theirs.conflicts.count, name)
            checked += 1
        }
        XCTAssertGreaterThan(checked, 20)
    }

    /// With no bases (the switch off) every case is exactly today's merge: no merged pair, no field merge.
    func test_bases_none_is_todays_rule_for_every_case() throws {
        for c in try Self.cases() {
            let name = M.str(c["name"]) ?? "?"
            let local = try M.state(c["local"]!), remote = try M.state(c["remote"]!)
            let off = try Engine.merge(local: [local.itemID: local], remote: [remote])
            let alsoOff = try Engine.merge(local: [local.itemID: local], remote: [remote], bases: [local.itemID: []],
                                           deviceID: nil)
            let noDevice = try Engine.merge(local: [local.itemID: local], remote: [remote], bases: nil,
                                            deviceID: EngineTests.A, accept: { _ in true })
            XCTAssertEqual(off, alsoOff, name)
            XCTAssertEqual(off, noDevice, name)
            XCTAssertTrue(off.merged.isEmpty, name)
        }
    }
}
