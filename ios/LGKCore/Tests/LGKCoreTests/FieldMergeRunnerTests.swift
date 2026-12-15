import XCTest
@testable import LGKCore

// Field merge through `SyncRunner.run` with phone stores (contract 2026-12-01, F10 and F11): two phones edit different
// fields (one item, no copy), the same field (one copy), the rollback gate (guard 3), the switch, R3, and F11 R1: no
// publisher ever seals two contents under one vector. Each commit runs the store's hook (`SyncBases.capture`), as
// `LocalStore` does.

private let LOGIN = "11111111-aaaa-4000-8000-000000000001"
private let SHOP = "22222222-aaaa-4000-8000-000000000002"

private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func canon(_ v: JSONValue?) -> [UInt8]? {
    guard let v else { return nil }
    return try? CanonicalJSON.encode(v, dialect: .utf8)
}

/// A phone login in normal form (what the phone itself would store).
private func login(_ id: String, label: String, at stamp: Int64) throws -> JSONValue {
    let record: [String: JSONValue] = [
        "id": .string(id), "kind": .string("web"), "label": .string(label), "username": .string("sam"),
        "password": .string("Maple-Orbit-7731"), "notes": .string(""), "tags": .array([]), "favorite": .bool(false),
        "created_at": .int(EngineTests.T0), "updated_at": .int(stamp),
        "scope": .object(["origin": .string("https://bank.example.com")]), "policy": .object([:]),
    ]
    return Wrapper.make(ns: .entry, record: try Normalise.normalForm(ns: .entry, record: .object(record)))
}

private struct Phone {
    let id: String
    var store = StoreSnapshot()
    var published: [ItemState] = []
}

/// Phones that sync by handing each other their last published states (a folder file or a Wi-Fi view).
private final class Phones {
    var phones: [Phone]
    var now = EngineTests.T0 + 1000
    /// "device|id|vector" -> the content first sealed under it.
    var sealed: [String: [UInt8]] = [:]
    var twoContents: [String] = []

    init(_ ids: [String]) { phones = ids.map { Phone(id: $0) } }

    var ids: Set<String> { Set(phones.map(\.id)) }

    /// One store commit with the commit hook (R1/R2 and pruning), as `LocalStore.commit` runs it.
    func commit(_ i: Int, records: [String: JSONValue], meta: [String: SyncMeta]? = nil, bases: SyncBaseStores? = nil) {
        let before = phones[i].store
        var after = before
        after.records = records
        if let meta { after.meta = meta }
        if let bases { after.bases = bases }
        after.revision += 1
        if SyncRunner.fieldMergeEnabled {
            after.bases = SyncBases.capture(before: before, after: after, grewOutside: bases != nil, now: now)
        }
        phones[i].store = after
    }

    func create(_ i: Int, _ id: String, label: String) throws {
        now += 10
        var records = phones[i].store.records
        records[id] = try login(id, label: label, at: now)
        commit(i, records: records)
    }

    /// A local edit of record keys (the editor saves a normal-form record with a new `updated_at`).
    func edit(_ i: Int, _ id: String, _ changes: [String: JSONValue]) throws {
        now += 10
        var records = phones[i].store.records
        var record = o(o(records[id])["record"])
        for (key, value) in changes { record[key] = value }
        record["updated_at"] = .int(now)
        records[id] = Wrapper.make(ns: .entry, record: try Normalise.normalForm(ns: .entry, record: .object(record)))
        commit(i, records: records)
    }

    /// Phone `i` runs one sync with the published states of `peers`, commits and publishes. `dropped`: the merge cannot
    /// be applied (as `SyncRunner.run` reports `apply-failed`): the phone commits and publishes its unmerged local
    /// states, with the counters its own edits took.
    @discardableResult
    func sync(_ i: Int, from peers: [Int], fieldMerge: Bool = true, dropped: Bool = false) -> RunReport {
        now += 10
        let views = peers.map { PeerView(deviceID: phones[$0].id, states: phones[$0].published) }
        let me = phones[i]
        let report = SyncRunner.run(store: me.store, views: views, device: me.id, now: now, known: ids,
                                    fieldMerge: fieldMerge)
        var own = report.ownStates ?? []
        if dropped {
            let local = SyncRunner.run(store: me.store, views: [], device: me.id, now: now, known: ids)
            if let records = local.records, let meta = local.meta { commit(i, records: records, meta: meta) }
            own = local.ownStates ?? []
        } else if let records = report.records, let meta = report.meta {
            commit(i, records: records, meta: meta, bases: report.bases)
        }
        for s in own {
            let vv = s.vv.keys.sorted().map { "\($0)=\(s.vv[$0]!)" }.joined(separator: ",")
            let key = "\(me.id)|\(s.itemID)|\(vv)"
            let body = s.deleted ? Array("deleted".utf8) : (canon(s.item) ?? [])
            if let first = sealed[key], first != body { twoContents.append(key) } else { sealed[key] = body }
        }
        phones[i].published = own
        return report
    }

    /// Every phone syncs with every other phone's last published states, in `order`.
    func round(_ order: [Int]) {
        for i in order { sync(i, from: order.filter { $0 != i }) }
    }

    func records(_ i: Int) -> [String: [UInt8]] { phones[i].store.records.compactMapValues(canon) }
}

final class FieldMergeRunnerTests: XCTestCase {
    static let P = RecordsTests.phone
    static let Q = EngineTests.B
    static let R = EngineTests.C

    private func pair() throws -> Phones {
        let g = Phones([Self.P, Self.Q])
        try g.create(0, LOGIN, label: "Bank")
        g.round([0, 1])
        g.round([0, 1])
        XCTAssertEqual(g.records(0), g.records(1))
        return g
    }

    private func field(_ i: Phones, _ phone: Int, _ key: String) -> JSONValue? {
        o(o(i.phones[phone].store.records[LOGIN])["record"])[key]
    }

    func test_two_phones_edit_different_fields_one_item_no_copy() throws {
        let g = try pair()
        try g.edit(0, LOGIN, ["password": .string("Cedar-Lamp-0912")])
        try g.edit(1, LOGIN, ["notes": .string("Security questions are in the safe.")])
        // R1: the edit remembered the published version as a base.
        XCTAssertEqual(SyncBases.candidates(g.phones[1].store.bases.own)[LOGIN]?.count, 1)
        let first = g.sync(0, from: [1])
        let second = g.sync(1, from: [0])
        let third = g.sync(0, from: [1])
        XCTAssertEqual(first.merged + second.merged + third.merged, 1)
        XCTAssertEqual(first.conflicts + second.conflicts + third.conflicts, 0)
        XCTAssertEqual(second.merged, 1)
        XCTAssertNotNil(second.bases)  // R3: both sides of the merged pair
        for phone in 0..<2 {
            XCTAssertEqual(g.phones[phone].store.records.count, 1)
            XCTAssertEqual(field(g, phone, "password"), .string("Cedar-Lamp-0912"))
            XCTAssertEqual(field(g, phone, "notes"), .string("Security questions are in the safe."))
        }
        XCTAssertEqual(g.records(0), g.records(1))
        XCTAssertEqual(g.phones[0].published, g.phones[1].published)
        // One more round changes nothing.
        let quiet = [g.sync(0, from: [1]), g.sync(1, from: [0])]
        XCTAssertEqual(quiet.map(\.applied), [0, 0])
        XCTAssertEqual(quiet.map(\.merged), [0, 0])
        XCTAssertEqual(g.twoContents, [])
    }

    func test_two_phones_edit_the_same_field_one_copy() throws {
        let g = try pair()
        try g.edit(0, LOGIN, ["label": .string("Bank (P)"), "notes": .string("kept")])  // the older edit: it loses
        try g.edit(1, LOGIN, ["label": .string("Bank (Q)")])
        var reports: [RunReport] = []
        for _ in 0..<2 { reports += [g.sync(0, from: [1]), g.sync(1, from: [0])] }
        XCTAssertEqual(reports.map(\.merged).reduce(0, +), 0)
        XCTAssertEqual(reports.map(\.conflicts).reduce(0, +), 1)
        XCTAssertEqual(g.records(0), g.records(1))
        XCTAssertEqual(g.phones[0].store.records.count, 2)  // the item and one conflict copy
        // The clash keeps the winner's label and the loser's other change in the merged item.
        for phone in 0..<2 {
            XCTAssertEqual(field(g, phone, "label"), .string("Bank (Q)"))
            XCTAssertEqual(field(g, phone, "notes"), .string("kept"))
        }
        XCTAssertEqual(g.twoContents, [])
    }

    /// Guard 3: a store whose group state says the vault was rolled back runs today's rule.
    func test_rollback_suspected_turns_field_merge_off() throws {
        let g = try pair()
        let identity = try KeyringTests.identity("B")
        g.phones[1].store.sync = SyncGroupState(groupID: "group-1", epoch: 1, key: Array(repeating: 9, count: 32),
                                                identity: identity, installID: "q", rollbackSuspected: 7)
        XCTAssertNil(SyncRunner.fieldMergeInputs(store: g.phones[1].store, licenseKeys: [:], blobs: nil, collections: false,
                                                 shares: .none, icons: false, fieldMerge: true, shareCollection: nil))
        XCTAssertNotNil(SyncRunner.fieldMergeInputs(store: g.phones[0].store, licenseKeys: [:], blobs: nil,
                                                    collections: false, shares: .none, icons: false, fieldMerge: true,
                                                    shareCollection: nil))
        try g.edit(0, LOGIN, ["password": .string("Cedar-Lamp-0912")])
        try g.edit(1, LOGIN, ["notes": .string("n")])
        g.sync(0, from: [1])
        let report = g.sync(1, from: [0])
        XCTAssertEqual(report.merged, 0)
        XCTAssertEqual(report.conflicts, 1)  // today's rule: winner and a copy
        XCTAssertEqual(g.phones[1].store.records.count, 2)
    }

    /// The run parameter (a read-only share member, the restore preview) and the switch both give today's rule.
    func test_field_merge_off_is_todays_rule() throws {
        let g = try pair()
        XCTAssertNil(SyncRunner.fieldMergeInputs(store: g.phones[0].store, licenseKeys: [:], blobs: nil, collections: false,
                                                 shares: .none, icons: false, fieldMerge: false, shareCollection: nil))
        try g.edit(0, LOGIN, ["password": .string("Cedar-Lamp-0912")])
        try g.edit(1, LOGIN, ["notes": .string("n")])
        g.sync(0, from: [1])
        let report = g.sync(1, from: [0], fieldMerge: false)
        XCTAssertEqual(report.merged, 0)
        XCTAssertEqual(report.conflicts, 1)
        XCTAssertNotNil(report.bases)  // R3 still remembers both sides of the clash, as the desktop's apply does
    }

    /// F11 R1: no publisher seals two contents under one vector, across merges, clashes, a failed commit and an edit
    /// between two runs (desktop `test_folder_publishers_never_seal_two_contents_under_one_vector`).
    func test_publishers_never_seal_two_contents_under_one_vector() throws {
        let g = Phones([Self.P, Self.Q, Self.R])
        try g.create(0, LOGIN, label: "Bank")
        try g.create(0, SHOP, label: "Shop")
        g.round([0, 1, 2])
        g.round([0, 1, 2])
        for n in 0..<3 {
            try g.edit(0, LOGIN, ["password": .string("a-pass-\(n)-1234")])
            try g.edit(1, LOGIN, ["notes": .string("b note \(n)")])
            try g.edit(2, SHOP, ["label": .string("Shop \(n)")])
            try g.edit(1, SHOP, ["label": .string("Shop b \(n)")])  // a clash
            if n == 1 {
                g.sync(0, from: [1, 2], dropped: true)  // one run fails after its merge: it publishes its old view
                g.sync(1, from: [0, 2])
                g.sync(2, from: [0, 1])
            } else {
                g.round([0, 1, 2])
            }
            try g.edit(0, LOGIN, ["password": .string("a-pass-\(n)-5678")])  // an edit between two runs
            g.round([2, 1, 0])
        }
        for _ in 0..<3 { g.round([0, 1, 2]) }
        XCTAssertEqual(g.records(0), g.records(1))
        XCTAssertEqual(g.records(1), g.records(2))
        XCTAssertEqual(g.twoContents, [])
        XCTAssertFalse(g.sealed.isEmpty)
        // The last password is in the item (the newest edit of it wins any clash) and the last notes are in the
        // item or a conflict copy of it, on every phone.
        for phone in 0..<3 {
            XCTAssertEqual(field(g, phone, "password"), .string("a-pass-2-5678"))
            let notes = g.phones[phone].store.records.values.map { o(o($0)["record"])["notes"] }
            XCTAssertTrue(notes.contains(.string("b note 2")))
        }
    }
}
