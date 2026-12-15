import XCTest
import Foundation
@testable import LGKCore

final class SyncSiblingsTests: XCTestCase {
    private let id = "11111111-aaaa-4000-8000-000000000001"
    private let now = EngineTests.T0 + 100

    private func wrapper(_ label: String, stamp: Int64, id: String? = nil) throws -> JSONValue {
        let record: JSONValue = .object([
            "id": .string(id ?? self.id), "kind": .string("web"), "label": .string(label), "username": .string("sam"),
            "password": .string("example-password"), "notes": .string(""), "tags": .array([]), "favorite": .bool(false),
            "created_at": .int(EngineTests.T0), "updated_at": .int(stamp),
            "scope": .object(["origin": .string("https://bank.example.com")]), "policy": .object([:]),
        ])
        return Wrapper.make(ns: .entry, record: try Normalise.normalForm(ns: .entry, record: record))
    }

    private func snapshots() throws -> [String: ItemState] {
        [
            "a": try ItemState(itemID: id, vv: ["A": 1, "dev-4": 1], deleted: false, deletedAt: nil,
                               item: wrapper("alpha", stamp: EngineTests.T0)),
            "b": try ItemState(itemID: id, vv: ["A": 1, "B": 2], deleted: true, deletedAt: now, item: nil),
            "c": try ItemState(itemID: id, vv: ["A": 1, "B": 1], deleted: false, deletedAt: nil,
                               item: wrapper("beta", stamp: EngineTests.T0 + 1)),
        ]
    }

    private func store(_ state: ItemState) throws -> StoreSnapshot {
        if let item = state.item {
            return StoreSnapshot(records: [id: item], meta: [id: try SyncMeta.live(item, vv: state.vv)])
        }
        return StoreSnapshot(meta: [id: SyncMeta.tomb(vv: state.vv, deletedAt: now)])
    }

    @discardableResult
    private func pull(_ state: ItemState, into store: inout StoreSnapshot, fieldMerge: Bool = true) -> RunReport {
        let report = SyncRunner.run(store: store, views: [PeerView(deviceID: "peer", states: [state])],
                                    device: "local", now: now, known: ["A", "B", "dev-4"], fieldMerge: fieldMerge)
        if let records = report.records, let meta = report.meta {
            store.records = records; store.meta = meta
            if let siblings = report.siblings { store.siblings = siblings }
            store.siblings = SyncSiblings.capture(after: store, now: now)
            if let raw = store.siblings.own {
                do {
                    let bytes = try CanonicalJSON.encode(raw, dialect: .utf8)
                    store.siblings.own = try CanonicalJSON.parse(bytes)
                } catch { XCTFail("Sibling metadata failed to roundtrip: \(error)") }
            }
        }
        return report
    }

    func testAllSixOrdersKeepOriginalAndJoinedVector() throws {
        let states = try snapshots()
        for fieldMerge in [true, false] {
            for order in ["abc", "acb", "bac", "bca", "cab", "cba"] {
                let names = order.map(String.init)
                var local = try store(XCTUnwrap(states[names[0]]))
                for name in names.dropFirst() {
                    let report = pull(try XCTUnwrap(states[name]), into: &local, fieldMerge: fieldMerge)
                    XCTAssertTrue(report.issues.isEmpty, "\(order): \(report.issues)")
                }
                XCTAssertEqual(local.records[id], states["a"]?.item, order)
                XCTAssertEqual(local.meta[id]?.vv, ["A": 1, "B": 2, "dev-4": 1], order)
                XCTAssertFalse(local.meta[id]?.deleted ?? true, order)
            }
        }
    }

    func testStandaloneMergeAllSixOrders() throws {
        guard case .object(let vector) = try CanonicalJSON.parse(Array(try Data(contentsOf: Vectors.fixture("sync/siblings/live_clash_delete.json")))),
              case .object(let snapshots)? = vector["snapshots"] else { throw JSONError.syntax }
        func states(_ value: JSONValue?) throws -> [ItemState] {
            try MergeVectors.arr(value).map(MergeVectors.state)
        }
        let expected = try states(vector["expected_after_sibling_sets"])
        for order in ["abc", "acb", "bac", "bca", "cab", "cba"] {
            let names = order.map(String.init)
            var local = Dictionary(uniqueKeysWithValues: try states(snapshots[names[0]]).map { ($0.itemID, $0) })
            for name in names.dropFirst() {
                let out = try Engine.merge(local: local, remote: states(snapshots[name]))
                for s in out.retiredCopies where local[s.itemID] == s { local.removeValue(forKey: s.itemID) }
                for s in out.upserts + out.deletes + out.copies { local[s.itemID] = s }
            }
            XCTAssertEqual(local.values.sorted { $0.itemID < $1.itemID }, expected, order)
        }
    }

    func testStandalonePromotionNeverRetiresUnmarkedCopy() throws {
        let states = try snapshots()
        let a = try XCTUnwrap(states["a"]), b = try XCTUnwrap(states["b"]), c = try XCTUnwrap(states["c"])
        let clash = try Engine.merge(local: [id: a], remote: [c])
        let joined = try XCTUnwrap(clash.upserts.first), copy = try XCTUnwrap(clash.copies.first)
        let unmarked = try ItemState(itemID: copy.itemID, vv: copy.vv, deleted: false, deletedAt: nil, item: copy.item)
        let out = try Engine.merge(local: [id: joined, copy.itemID: unmarked], remote: [b])
        XCTAssertTrue(out.retiredCopies.isEmpty)
        XCTAssertNotEqual(out.upserts.first?.item, a.item)
        let supplied = try Engine.merge(local: [id: joined, copy.itemID: copy], remote: [b, unmarked])
        XCTAssertTrue(supplied.retiredCopies.isEmpty)
        XCTAssertNotEqual(supplied.upserts.first?.item, a.item)
        XCTAssertEqual(copy, unmarked) // Evidence does not affect state equality.
    }

    func testStateEvidenceUsesCanonicalBytes() throws {
        let composed = try ItemState(itemID: id, vv: ["A": 1], deleted: false, deletedAt: nil,
                                     item: .object(["text": .string("\u{00e9}")]))
        let decomposed = try ItemState(itemID: id, vv: ["A": 1], deleted: false, deletedAt: nil,
                                       item: .object(["text": .string("e\u{0301}")]))
        XCTAssertNotEqual(composed, decomposed)
    }

    func testSameFoldRetiresOnlyUnpublishedCopy() throws {
        let states = try snapshots()
        let a = try XCTUnwrap(states["a"]), b = try XCTUnwrap(states["b"]), c = try XCTUnwrap(states["c"])
        let clash = try Engine.merge(local: [id: a], remote: [c])
        let copy = try XCTUnwrap(clash.copies.first)
        let supplied = try ItemState(itemID: copy.itemID, vv: copy.vv, deleted: false, deletedAt: nil, item: copy.item)
        for includeCopy in [false, true] {
            let fold = Engine.fold(local: [id: a], views: [
                PeerView(deviceID: "p1", states: [c]),
                PeerView(deviceID: "p2", states: includeCopy ? [b, supplied] : [b])
            ])
            XCTAssertTrue(fold.badViews.isEmpty)
            XCTAssertEqual(fold.outcome.upserts.first { $0.itemID == id }?.item, a.item)
            let all = fold.outcome.upserts + fold.outcome.copies
            XCTAssertEqual(all.contains { $0.itemID == copy.itemID }, includeCopy)
        }
    }

    func testPeerCannotSupplyPrivateProjectionOrCopyMarkers() throws {
        let states = try snapshots()
        let a = try XCTUnwrap(states["a"]), b = try XCTUnwrap(states["b"]), c = try XCTUnwrap(states["c"])
        let clash = try Engine.merge(local: [id: a], remote: [c])
        let joined = try XCTUnwrap(clash.upserts.first), copy = try XCTUnwrap(clash.copies.first)
        // A directly constructed peer view may contain marked results from another merge.
        // It must behave like a decoded wire view and preserve the peer's copy.
        let fold = Engine.fold(local: [id: b], views: [PeerView(deviceID: "peer", states: [joined, copy])])
        XCTAssertTrue(fold.badViews.isEmpty)
        XCTAssertEqual(fold.outcome.upserts.first { $0.itemID == id }?.item, c.item)
        XCTAssertTrue((fold.outcome.upserts + fold.outcome.copies).contains { $0.itemID == copy.itemID })
    }

    func testCopyRetainedAndEditedEvidenceCannotPromote() throws {
        let states = try snapshots()
        var local = try store(XCTUnwrap(states["a"]))
        XCTAssertTrue(pull(try XCTUnwrap(states["c"]), into: &local).issues.isEmpty)
        let copy = try XCTUnwrap(local.records.keys.first { $0 != id })
        let saved = try XCTUnwrap(local.records[copy])
        var clean = local
        XCTAssertTrue(pull(try XCTUnwrap(states["b"]), into: &clean).issues.isEmpty)
        XCTAssertEqual(clean.records[copy], saved)
        XCTAssertEqual(clean.records[id], states["a"]?.item)

        local.records[copy] = try wrapper("edited copy", stamp: EngineTests.T0 + 2, id: copy)
        XCTAssertTrue(pull(try XCTUnwrap(states["b"]), into: &local).issues.isEmpty)
        XCTAssertNotEqual(local.records[id], states["a"]?.item)
        XCTAssertNotEqual(local.records[copy], saved)
        XCTAssertNil(local.siblings.own)
    }

    func testEditedJoinedRecordCannotPromote() throws {
        let states = try snapshots()
        var local = try store(XCTUnwrap(states["a"]))
        XCTAssertTrue(pull(try XCTUnwrap(states["c"]), into: &local).issues.isEmpty)
        let edited = try wrapper("new local edit", stamp: EngineTests.T0 + 3)
        local.records[id] = edited
        XCTAssertTrue(pull(try XCTUnwrap(states["b"]), into: &local).issues.isEmpty)
        XCTAssertEqual(local.records[id], edited)
        XCTAssertNil(local.siblings.own)
    }

    func testCopyChangedDuringSameFoldCannotPromoteOrBeBound() throws {
        let states = try snapshots()
        let a = try XCTUnwrap(states["a"]), b = try XCTUnwrap(states["b"]), c = try XCTUnwrap(states["c"])
        let clash = try Engine.merge(local: [id: a], remote: [c])
        let copy = try XCTUnwrap(clash.copies.first)
        let changedVV = try VersionVector.bump(copy.vv, device: "p2")
        let changed = try ItemState(itemID: copy.itemID, vv: changedVV, deleted: false, deletedAt: nil,
                                    item: wrapper("edited copy", stamp: EngineTests.T0 + 2, id: copy.itemID))
        let deleted = try ItemState(itemID: copy.itemID, vv: changedVV, deleted: true, deletedAt: now, item: nil)
        for replacement in [changed, deleted] {
            let report = SyncRunner.run(store: try store(a),
                                        views: [PeerView(deviceID: "p1", states: [c]),
                                                PeerView(deviceID: "p2", states: [b, replacement])],
                                        device: "local", now: now, known: ["A", "B", "dev-4"])
            XCTAssertTrue(report.issues.isEmpty, "\(report.issues)")
            XCTAssertNotEqual(report.records?[id], a.item)
            XCTAssertNil(report.siblings?.own)
        }
    }

    func testMalformedWitnessCannotPromote() throws {
        let states = try snapshots()
        var local = try store(XCTUnwrap(states["a"]))
        XCTAssertTrue(pull(try XCTUnwrap(states["c"]), into: &local).issues.isEmpty)
        guard case .object(var root)? = local.siblings.own, case .object(var items)? = root["items"],
              case .array(var rows)? = items[id], case .object(var witness)? = rows.first else {
            return XCTFail("Expected a persisted clash witness")
        }
        witness["loser_digest"] = .string(String(repeating: "0", count: 64))
        rows[0] = .object(witness); items[id] = .array(rows); root["items"] = .object(items)
        local.siblings.own = .object(root)
        XCTAssertTrue(pull(try XCTUnwrap(states["b"]), into: &local).issues.isEmpty)
        XCTAssertNotEqual(local.records[id], states["a"]?.item)
        XCTAssertNil(local.siblings.own)
    }

    func testSiblingTimestampBounds() throws {
        let states = try snapshots()
        var local = try store(XCTUnwrap(states["a"]))
        XCTAssertTrue(pull(try XCTUnwrap(states["c"]), into: &local).issues.isEmpty)
        let raw = try XCTUnwrap(local.siblings.own)
        XCTAssertFalse(SyncSiblings.load(raw, now: now).isEmpty)
        XCTAssertTrue(SyncSiblings.load(raw, now: .min).isEmpty)
        XCTAssertTrue(SyncSiblings.load(raw, now: now - 1).isEmpty)
        XCTAssertTrue(SyncSiblings.load(raw, now: now + SyncSiblings.maxAge + 1).isEmpty)
    }
}
