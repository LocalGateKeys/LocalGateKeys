import XCTest
@testable import LGKCore

// The base store (contract 2026-12-01 F3, desktop `vault_bridge_bases`): remember, prune, the size limit, a corrupted
// store, R3 pairs and the commit hook R1/R2 with its drop cases. Port of the base store section of the desktop's
// `tests/test_sync_field_merge_units.py` plus the hook cases of `tests/test_sync_field_merge.py`.

private let A = EngineTests.A
private let B = EngineTests.B
private let ID = "11111111-aaaa-4000-8000-000000000001"

private func j(_ text: String) -> JSONValue { try! CanonicalJSON.parse(Array(text.utf8)) }
private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func size(_ v: JSONValue) -> Int { ((try? CanonicalJSON.encode(v, dialect: .utf8)) ?? []).count }

/// A login wrapper; `notes` and `label` vary it.
private func w(notes: String = "", label: String = "Bank", at updatedAt: Int64 = 100) -> JSONValue {
    let record: [String: JSONValue] = [
        "id": .string(ID), "kind": .string("web"), "created_at": .int(10), "updated_at": .int(updatedAt),
        "label": .string(label), "username": .string("sam"), "password": .string("p0"), "notes": .string(notes),
        "tags": .array([.string("home")]), "favorite": .bool(false), "password_history": .array([]),
        "policy": .object(["fill": .string("click"), "save_prompts": .bool(true)]),
        "scope": .object(["origin": .string("https://bank.example")]),
    ]
    return .object(["ns": .string("entry"), "schema": .int(1), "updated_at": .int(updatedAt), "record": .object(record)])
}

final class SyncBasesTests: XCTestCase {
    func test_the_limits_are_the_contracts() {
        XCTAssertEqual(SyncBases.maxEntries, 4)
        XCTAssertEqual(SyncBases.maxVVs, 4)
        XCTAssertEqual(SyncBases.maxAgeDays, 90)
        XCTAssertEqual(SyncBases.maxBytes, 4 * 1024 * 1024)
        XCTAssertEqual(SyncBases.version, 1)
    }

    func test_remember_keeps_newest_first_and_bounds() {
        var items: SyncBases.Items = [:]
        let first = SyncBases.remember(&items, ID, w(), [A: 1], now: 10)
        XCTAssertTrue(first)
        let again = SyncBases.remember(&items, ID, w(), [A: 1], now: 11)
        XCTAssertFalse(again)  // same wrapper and vector: nothing new
        let newVector = SyncBases.remember(&items, ID, w(), [A: 1, B: 1], now: 12)
        XCTAssertTrue(newVector)
        XCTAssertEqual(items[ID]?.first?.vvs, [[A: 1, B: 1], [A: 1]])
        XCTAssertEqual(items[ID]?.first?.at, 12)
        for n in 2..<(2 + SyncBases.maxVVs + 2) {
            SyncBases.remember(&items, ID, w(), [A: Int64(n)], now: Int64(20 + n))
        }
        XCTAssertEqual(items[ID]?.first?.vvs.count, SyncBases.maxVVs)
        for n in 0..<(SyncBases.maxEntries + 2) {
            SyncBases.remember(&items, ID, w(label: "v\(n)"), [A: Int64(100 + n)], now: Int64(100 + n))
        }
        XCTAssertEqual(items[ID]?.count, SyncBases.maxEntries)
        XCTAssertEqual(o(o(items[ID]?.first?.wrapper)["record"])["label"], JSONValue.string("v\(SyncBases.maxEntries + 1)"))
        let otherNS = SyncBases.remember(&items, ID, j(#"{"ns":"collection"}"#), [A: 1], now: 1)
        XCTAssertFalse(otherNS)
        let noVector = SyncBases.remember(&items, ID, w(), [:], now: 1)
        XCTAssertFalse(noVector)
        let badID = SyncBases.remember(&items, "bad id!", w(), [A: 1], now: 1)
        XCTAssertFalse(badID)
    }

    func test_prune_by_age_and_liveness() {
        var items: SyncBases.Items = [:]
        SyncBases.remember(&items, ID, w(), [A: 1], now: 0)
        SyncBases.remember(&items, "other-id", w(), [A: 1], now: 1_000_000_000)
        SyncBases.prune(&items, now: 1_000_000_000) { _ in true }
        XCTAssertEqual(Array(items.keys), ["other-id"])  // the first is older than maxAgeDays
        SyncBases.prune(&items, now: 1_000_000_000) { $0 != "other-id" }
        XCTAssertTrue(items.isEmpty)
    }

    func test_enforce_bytes_drops_the_oldest_first() {
        var personal: SyncBases.Items = [:], share: SyncBases.Items = [:]
        SyncBases.remember(&personal, ID, w(notes: String(repeating: "x", count: 500)), [A: 1], now: 1)
        SyncBases.remember(&share, ID, w(notes: String(repeating: "y", count: 500)), [A: 1], now: 2)
        SyncBases.remember(&personal, "second", w(notes: String(repeating: "z", count: 500)), [A: 1], now: 3)
        var stores: [String: SyncBases.Items] = ["": personal, "col": share]
        var total = 0
        for items in stores.values {
            for entries in items.values {
                for e in entries { total += size(SyncBases.encode(e)) }
            }
        }
        SyncBases.enforceBytes(&stores, limit: total - 1)
        XCTAssertNil(stores[""]?[ID])
        XCTAssertNotNil(stores["col"]?[ID])
        XCTAssertNotNil(stores[""]?["second"])
        // Under the limit nothing goes.
        var untouched: [String: SyncBases.Items] = ["": personal]
        SyncBases.enforceBytes(&untouched)
        XCTAssertEqual(untouched[""], personal)
    }

    func test_a_corrupted_store_reads_as_no_bases() throws {
        var good: SyncBases.Items = [:]
        SyncBases.remember(&good, ID, w(), [A: 1], now: 5)
        let raw = try XCTUnwrap(SyncBases.encode(good))
        XCTAssertEqual(SyncBases.items(raw, checkDigests: true), good)
        // A tampered wrapper no longer matches its digest: no base from it.
        var store = o(raw), ids = o(store["items"])
        guard case .array(var entries)? = ids[ID] else { return XCTFail("entries") }
        var entry = o(entries[0]), wrapper = o(entry["wrapper"]), record = o(wrapper["record"])
        record["label"] = .string("tampered")
        wrapper["record"] = .object(record)
        entry["wrapper"] = .object(wrapper)
        entries[0] = .object(entry)
        ids[ID] = .array(entries)
        store["items"] = .object(ids)
        XCTAssertEqual(SyncBases.items(.object(store), checkDigests: true), [:])
        XCTAssertTrue(SyncBases.candidates(.object(store)).isEmpty)
        let broken = [
            "[]", #"{"version":2,"items":{}}"#, #"{"version":1,"items":[]}"#, #"{"version":1,"items":{"\#(ID)":3}}"#,
            #"{"version":1,"items":{"bad id!":[]}}"#, #"{"version":1,"items":{},"x":1}"#, "null", #""text""#,
        ]
        for text in broken {
            XCTAssertEqual(SyncBases.items(j(text), checkDigests: true), [:], text)
            XCTAssertTrue(SyncBases.candidates(j(text)).isEmpty, text)
        }
        XCTAssertTrue(SyncBases.candidates(nil).isEmpty)
        // A bad entry is left out, the rest is kept.
        var odd = o(raw), oddIDs = o(odd["items"])
        guard case .array(let goodEntries)? = oddIDs[ID] else { return XCTFail("entries") }
        oddIDs[ID] = .array(goodEntries + [j(#"{"digest":"short"}"#)])
        odd["items"] = .object(oddIDs)
        XCTAssertEqual(SyncBases.items(.object(odd), checkDigests: true), good)
        // Candidates: one per vector of each entry.
        let candidates = SyncBases.candidates(raw)
        XCTAssertEqual(candidates.count, 1)
        XCTAssertEqual(candidates[ID]?.count, 1)
        XCTAssertEqual(candidates[ID]?.first?.0, [A: 1])
        XCTAssertEqual(candidates[ID]?.first?.1, w())
    }

    func test_remember_pairs_stores_both_live_sides_and_writes_only_when_it_grew() throws {
        let lv: [String: Int64] = [A: 4, B: 2], rv: [String: Int64] = [A: 3, B: 3]
        let loc = try ItemState(itemID: ID, vv: lv, deleted: false, deletedAt: nil, item: w(notes: "n"))
        let rem = try ItemState(itemID: ID, vv: rv, deleted: false, deletedAt: nil, item: w(at: 101))
        let first = SyncBases.rememberPairs(nil, [(loc, rem)], now: 7)
        let raw = try XCTUnwrap(try XCTUnwrap(first))
        XCTAssertEqual(SyncBases.items(raw, checkDigests: true)[ID]?.map(\.vvs), [[rv], [lv]])
        XCTAssertNil(SyncBases.rememberPairs(raw, [(loc, rem)], now: 8))  // nothing new: no write
        // A tombstone side is not remembered.
        let gone = try ItemState(itemID: ID, vv: [A: 5, B: 3], deleted: true, deletedAt: 9, item: nil)
        let other = try ItemState(itemID: ID, vv: [A: 4, B: 4], deleted: false, deletedAt: nil, item: w(notes: "m"))
        let second = try XCTUnwrap(try XCTUnwrap(SyncBases.rememberPairs(raw, [(other, gone)], now: 9)))
        XCTAssertEqual(SyncBases.items(second, checkDigests: true)[ID]?.count, 3)
    }

    // MARK: the commit hook (R1 / R2) and what drops a store

    private func published() throws -> StoreSnapshot {
        StoreSnapshot(records: [ID: w()], meta: [ID: try SyncMeta.live(w(), vv: [A: 1])])
    }

    func test_r1_an_edit_remembers_the_published_version() throws {
        let before = try published()
        var after = before
        after.records[ID] = w(notes: "edited", at: 101)
        let out = SyncBases.capture(before: before, after: after, grewOutside: false, now: 50)
        let candidates = SyncBases.candidates(out.own)
        XCTAssertEqual(candidates[ID]?.count, 1)
        XCTAssertEqual(candidates[ID]?.first?.0, [A: 1])
        XCTAssertEqual(candidates[ID]?.first?.1, w())
        XCTAssertTrue(out.shares.isEmpty)
        // A second edit before the next sync: the stored record is no longer the published one, nothing new.
        var later = after
        later.bases = out
        later.records[ID] = w(notes: "edited twice", at: 102)
        XCTAssertEqual(SyncBases.capture(before: after, after: later, grewOutside: false, now: 60), out)
    }

    func test_r2_a_vector_only_change_remembers_the_old_vector() throws {
        let before = try published()
        var after = before
        after.meta[ID] = try SyncMeta.live(w(), vv: [A: 1, B: 1])
        let out = SyncBases.capture(before: before, after: after, grewOutside: false, now: 50)
        XCTAssertEqual(SyncBases.candidates(out.own)[ID]?.map { $0.0 }, [[A: 1]])
    }

    func test_no_change_and_the_first_commit_remember_nothing() throws {
        let snap = try published()
        XCTAssertNil(SyncBases.capture(before: snap, after: snap, grewOutside: false, now: 50).own)
        XCTAssertNil(SyncBases.capture(before: nil, after: snap, grewOutside: false, now: 50).own)
    }

    func test_reset_delete_age_and_a_left_share_drop_bases() throws {
        let before = try published()
        var edited = before
        edited.records[ID] = w(notes: "edited", at: 101)
        edited.bases = SyncBases.capture(before: before, after: edited, grewOutside: false, now: 50)
        XCTAssertNotNil(edited.bases.own)
        // Reset sync: no meta, no store.
        var reset = edited
        reset.meta = [:]
        XCTAssertNil(SyncBases.capture(before: edited, after: reset, grewOutside: true, now: 60).own)
        // The item deleted (a tombstone meta) or gone: its entries are pruned.
        var deleted = edited
        deleted.records[ID] = nil
        deleted.meta[ID] = SyncMeta.tomb(vv: [A: 2], deletedAt: 60)
        XCTAssertNil(SyncBases.capture(before: edited, after: deleted, grewOutside: false, now: 60).own)
        // Older than maxAgeDays.
        let old = 50 + SyncBases.maxAgeDays * 86400 + 1
        XCTAssertNil(SyncBases.capture(before: edited, after: edited, grewOutside: false, now: old).own)
        // A share store whose share group is gone (left, or no share list at all) is dropped.
        var left = edited
        left.bases.shares["share-group-1"] = edited.bases.own
        XCTAssertTrue(SyncBases.capture(before: edited, after: left, grewOutside: false, now: 60).shares.isEmpty)
    }

    func test_store_change_keeps_or_sets_the_stores() {
        let stored = SyncBaseStores(own: j(#"{"version":1,"items":{}}"#))
        XCTAssertEqual(StoreChange.Bases.keep, StoreChange.Bases.keep)
        let kept = StoreChange(baseRevision: 0, records: [:], meta: [:], sync: nil)
        XCTAssertEqual(kept.bases(after: stored), stored)
        let cleared = StoreChange(baseRevision: 0, records: [:], meta: [:], sync: nil, bases: .set(SyncBaseStores()))
        XCTAssertEqual(cleared.bases(after: stored), SyncBaseStores())
        XCTAssertTrue(SyncBaseStores().isEmpty)
        XCTAssertFalse(stored.isEmpty)
    }
}
