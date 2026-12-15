import XCTest
@testable import LGKCore

// Field merge (contract 2026-12-01, F4): every unit kind, every fallback, the vector rule, idempotence, symmetry and
// the rolled-back guard of one pair. Port of the desktop's `tests/test_sync_field_merge_units.py` (the base store
// part is in SyncBasesTests).

private let A = EngineTests.A
private let B = EngineTests.B
private let C = EngineTests.C
private let ID = "11111111-aaaa-4000-8000-000000000001"
private let LV: [String: Int64] = [A: 4, B: 2]
private let RV: [String: Int64] = [A: 3, B: 3]

private func j(_ text: String) -> JSONValue { try! CanonicalJSON.parse(Array(text.utf8)) }
private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func a(_ v: JSONValue?) -> [JSONValue] { if case .array(let x)? = v { return x }; return [] }
private func canon(_ v: JSONValue?) -> [UInt8]? {
    guard let v else { return nil }
    return try? CanonicalJSON.encode(v, dialect: .utf8)
}

private let entryRecord = #"{"id":"11111111-aaaa-4000-8000-000000000001","kind":"web","created_at":10,"label":"Bank","username":"sam","password":"p0","notes":"","tags":["home"],"favorite":false,"password_history":[],"policy":{"fill":"click","save_prompts":true},"scope":{"origin":"https://bank.example"}}"#

/// Desktop `entry()`: a login wrapper; `set` (a JSON object) replaces record keys, `drop` removes them (ABSENT).
private func entry(_ set: String = "{}", at updatedAt: Int64 = 100, drop: [String] = []) -> JSONValue {
    var record = o(j(entryRecord))
    record["updated_at"] = .int(updatedAt)
    for (key, value) in o(j(set)) { record[key] = value }
    for key in drop { record.removeValue(forKey: key) }
    return .object(["ns": .string("entry"), "schema": .int(1), "updated_at": .int(updatedAt), "record": .object(record)])
}

/// Desktop `item()`: schema 2 exactly when the kind is not a note and the payload has non-empty `fields`.
private func item(_ kind: String = "note", at updatedAt: Int64 = 100, payload: JSONValue? = nil,
                  set: String = "{}") -> JSONValue {
    var record: [String: JSONValue] = [
        "id": .string(ID), "kind": .string(kind), "created_at": .int(10), "updated_at": .int(updatedAt),
        "title": .string("Thing"), "tags": .array([]), "favorite": .bool(false),
    ]
    record["payload"] = payload ?? j(#"{"body":"x"}"#)
    for (key, value) in o(j(set)) { record[key] = value }
    let hasFields = !a(o(record["payload"])["fields"]).isEmpty
    let schema: Int64 = kind != "note" && hasFields ? 2 : 1
    return .object(["ns": .string("item"), "schema": .int(schema), "updated_at": .int(updatedAt), "record": .object(record)])
}

/// The wrapper with top-level keys replaced (desktop `_with`).
private func with(_ w: JSONValue, _ top: String) -> JSONValue {
    var out = o(w)
    for (key, value) in o(j(top)) { out[key] = value }
    return .object(out)
}

/// The wrapper with record keys replaced (desktop `_with_record`).
private func withRecord(_ w: JSONValue, _ fields: String) -> JSONValue {
    var out = o(w)
    var record = o(out["record"])
    for (key, value) in o(j(fields)) { record[key] = value }
    out["record"] = .object(record)
    return .object(out)
}

private func fm(_ base: JSONValue?, _ local: JSONValue?, _ remote: JSONValue?,
                localWins: Bool = false) -> FieldMerge.Merged? {
    FieldMerge.fieldMerge(base: base, local: local, remote: remote, winner: localWins ? local : remote)
}

private func rec(_ m: FieldMerge.Merged?) -> [String: JSONValue] { o(o(m?.wrapper)["record"]) }

private func row(_ n: Int) -> String { #"{"changed_at":\#(1000 + n),"password":"old-\#(n)"}"# }
private func rows(_ ns: [Int]) -> String { "[" + ns.map(row).joined(separator: ",") + "]" }

private func st(_ w: JSONValue?, _ vv: [String: Int64], deleted: Bool = false) -> ItemState {
    try! ItemState(itemID: ID, vv: vv, deleted: deleted, deletedAt: deleted ? 50 : nil, item: deleted ? nil : w)
}

/// Desktop `run()` (renamed: XCTestCase has a `run()`): one merge of `local` and `remote` with one base
/// candidate, held at the meet unless `baseVV` is given.
private func pair(_ localW: JSONValue, _ localVV: [String: Int64], _ remoteW: JSONValue, _ remoteVV: [String: Int64],
                 base: JSONValue, baseVV: [String: Int64]? = nil, device: String? = A,
                 accept: ((JSONValue) -> Bool)? = nil, bases: Bool = true) throws -> (MergeOutcome, ItemState, ItemState) {
    let loc = st(localW, localVV), rem = st(remoteW, remoteVV)
    let candidates: Engine.BaseCandidates? =
        bases ? [ID: [(baseVV ?? VersionVector.meet(localVV, remoteVV), base)]] : nil
    let out = try Engine.merge(local: [ID: loc], remote: [rem], bases: candidates, deviceID: device, accept: accept)
    return (out, loc, rem)
}

/// Today's rule for the same pair (desktop `_today`).
private func today(_ localW: JSONValue, _ remoteW: JSONValue) throws -> MergeOutcome {
    try Engine.merge(local: [ID: st(localW, LV)], remote: [st(remoteW, RV)])
}

final class FieldMergeTests: XCTestCase {
    // MARK: meet and findBase (F4.3)

    func test_meet_is_the_componentwise_minimum_without_zeros() {
        XCTAssertEqual(VersionVector.meet([A: 3, B: 2], [A: 2, B: 5, C: 1]), [A: 2, B: 2])
        XCTAssertEqual(VersionVector.meet([A: 3], [B: 3]), [:])
        XCTAssertEqual(VersionVector.meet([A: 1, B: 0], [A: 1, B: 4]), [A: 1])
    }

    func test_find_base_needs_exactly_one_content_at_the_meet() {
        let w1 = entry(#"{"label":"one"}"#), w2 = entry(#"{"label":"two"}"#)
        let va: [String: Int64] = [A: 4, B: 2], vb: [String: Int64] = [A: 3, B: 3]
        XCTAssertEqual(FieldMerge.findBase([([A: 3, B: 2], w1)], va, vb), w1)
        XCTAssertEqual(FieldMerge.findBase([([B: 2, A: 3, C: 0], w1)], va, vb), w1)  // canonical form compared
        XCTAssertNil(FieldMerge.findBase([([A: 3, B: 1], w1)], va, vb))  // not at the meet
        XCTAssertEqual(FieldMerge.findBase([([A: 3, B: 2], w1), ([A: 3, B: 2], w1)], va, vb), w1)  // same content
        XCTAssertNil(FieldMerge.findBase([([A: 3, B: 2], w1), ([A: 3, B: 2], w2)], va, vb))  // two wrappers: ambiguous
        XCTAssertNil(FieldMerge.findBase([([A: 3, B: 2], w2), ([A: 3, B: 2], w1), ([A: 3, B: 2], w2)], va, vb))
        XCTAssertEqual(FieldMerge.findBase([([A: 3, B: 2], JSONValue.null), ([A: 3, B: 2], w1)], va, vb), w1)  // tombstone
        XCTAssertNil(FieldMerge.findBase([([A: 3], w1)], [A: 3], [B: 1]))  // empty meet
        XCTAssertNil(FieldMerge.findBase(nil, va, vb))
    }

    // MARK: one unit at a time (F4.4, F4.5)

    func test_scalar_unit_rules() {
        let base = entry(#"{"label":"Bank"}"#)
        XCTAssertEqual(rec(fm(base, entry(#"{"label":"X"}"#), entry(#"{"label":"X"}"#)))["label"], j(#""X""#))
        XCTAssertEqual(rec(fm(base, entry(#"{"label":"Bank"}"#), entry(#"{"label":"R"}"#, at: 101)))["label"], j(#""R""#))
        XCTAssertEqual(rec(fm(base, entry(#"{"label":"L"}"#), entry(#"{"label":"Bank"}"#, at: 101)))["label"], j(#""L""#))
        var clash = fm(base, entry(#"{"label":"L"}"#), entry(#"{"label":"R"}"#, at: 101))
        XCTAssertEqual(clash?.clash, true)
        XCTAssertEqual(rec(clash)["label"], j(#""R""#))  // the rank winner's value
        clash = fm(base, entry(#"{"label":"L"}"#), entry(#"{"label":"R"}"#, at: 101), localWins: true)
        XCTAssertEqual(clash?.clash, true)
        XCTAssertEqual(rec(clash)["label"], j(#""L""#))
    }

    func test_absent_differs_from_null() {
        let result = fm(entry(#"{"totp":null}"#), entry(drop: ["totp"]), entry(#"{"totp":null}"#, at: 101))
        XCTAssertNotNil(result)
        XCTAssertNil(rec(result)["totp"])
        XCTAssertEqual(result?.clash, false)
        let second = fm(entry(), entry(#"{"totp":null}"#), entry(at: 101))
        XCTAssertEqual(rec(second)["totp"], JSONValue.null)
    }

    func test_set_unit_adds_and_removes_and_orders_winner_first() {
        let base = entry(#"{"tags":["x","y"]}"#)
        let result = fm(base, entry(#"{"tags":["x","y","z"]}"#), entry(#"{"tags":["y","w"]}"#, at: 101))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(rec(result)["tags"], j(#"["y","w","z"]"#))  // x removed by remote, z and w added
        let gone = fm(base, entry(#"{"tags":["x"]}"#), entry(#"{"tags":["y"]}"#, at: 101))
        XCTAssertEqual(rec(gone)["tags"], j("[]"))  // each side removed one: the winner holds the key, so []
        let absent = fm(entry(#"{"tags":["x"]}"#), entry(drop: ["tags"]), entry(at: 101, drop: ["tags"]))
        XCTAssertNotNil(absent)
        XCTAssertNil(rec(absent)["tags"])
    }

    func test_set_unit_that_is_not_a_string_set_is_a_scalar() {
        let result = fm(entry(#"{"tags":["x","x"]}"#), entry(#"{"tags":["x","x","l"]}"#),
                        entry(#"{"tags":["x","x","r"]}"#, at: 101))
        XCTAssertEqual(result?.clash, true)
        XCTAssertEqual(rec(result)["tags"], j(#"["x","x","r"]"#))
    }

    func test_rows_by_name() {
        let pin = #"{"name":"PIN","value":"1"}"#, door = #"{"name":"Door","value":"9"}"#
        let base = entry(#"{"custom_fields":[\#(pin)]}"#)
        let editVsAdd = fm(base, entry(#"{"custom_fields":[{"name":"PIN","value":"2"}]}"#),
                           entry(#"{"custom_fields":[\#(pin),\#(door)]}"#, at: 101))
        XCTAssertEqual(editVsAdd?.clash, false)
        XCTAssertEqual(rec(editVsAdd)["custom_fields"], j(#"[{"name":"PIN","value":"2"},\#(door)]"#))
        let deleteVsSame = fm(base, entry(#"{"custom_fields":[]}"#), entry(#"{"custom_fields":[\#(pin),\#(door)]}"#, at: 101))
        XCTAssertEqual(rec(deleteVsSame)["custom_fields"], j("[\(door)]"))
        let deleteVsEdit = fm(base, entry(#"{"custom_fields":[]}"#),
                              entry(#"{"custom_fields":[{"name":"PIN","value":"3"}]}"#, at: 101))
        XCTAssertEqual(deleteVsEdit?.clash, true)
        XCTAssertEqual(rec(deleteVsEdit)["custom_fields"], j(#"[{"name":"PIN","value":"3"}]"#))
    }

    func test_rows_with_duplicate_names_are_a_scalar() {
        let dup = #"{"name":"PIN","value":"1"},{"name":"PIN","value":"2"}"#
        let result = fm(entry(#"{"custom_fields":[\#(dup)]}"#),
                        entry(#"{"custom_fields":[\#(dup),{"name":"A","value":"a"}]}"#),
                        entry(#"{"custom_fields":[\#(dup),{"name":"B","value":"b"}]}"#, at: 101))
        XCTAssertEqual(result?.clash, true)
    }

    func test_history_rows_union_and_removal() {
        let base = entry(#"{"password_history":\#(rows([1, 2]))}"#)
        let result = fm(base, entry(#"{"password_history":\#(rows([3, 1, 2]))}"#),
                        entry(#"{"password_history":\#(rows([4, 1]))}"#, at: 101))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(rec(result)["password_history"], j(rows([4, 3, 1])))  // newest first, row 2 removed by remote
    }

    func test_history_overflow_without_clash_falls_back_and_with_clash_trims() {
        let base = Array(0..<6)
        let left = Array(10..<15) + base, right = Array(20..<25) + base
        let baseW = entry(#"{"password_history":\#(rows(base))}"#)
        XCTAssertNil(fm(baseW, entry(#"{"password_history":\#(rows(left))}"#),
                        entry(#"{"password_history":\#(rows(right))}"#, at: 101)))  // F4.5: no clash, today's rule
        let clash = fm(baseW, entry(#"{"password_history":\#(rows(left)),"label":"L"}"#),
                       entry(#"{"password_history":\#(rows(right)),"label":"R"}"#, at: 101))
        XCTAssertEqual(clash?.clash, true)
        XCTAssertEqual(a(rec(clash)["password_history"]).count, FieldMerge.historyRowsKept)
    }

    func test_history_with_duplicate_rows_is_a_scalar() {
        let dup = [1, 1]
        let result = fm(entry(#"{"password_history":\#(rows(dup))}"#), entry(#"{"password_history":\#(rows(dup + [2]))}"#),
                        entry(#"{"password_history":\#(rows(dup + [3]))}"#, at: 101))
        XCTAssertEqual(result?.clash, true)
        XCTAssertEqual(rec(result)["password_history"], j(rows(dup + [3])))
    }

    func test_policy_keys_merge_one_by_one() {
        let base = entry(#"{"policy":{"fill":"click","save_prompts":true}}"#)
        let result = fm(base, entry(#"{"policy":{"fill":"auto","save_prompts":true}}"#),
                        entry(#"{"policy":{"fill":"click","save_prompts":false,"require_master_password":true}}"#, at: 101))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(rec(result)["policy"], j(#"{"fill":"auto","require_master_password":true,"save_prompts":false}"#))
    }

    func test_policy_that_is_not_an_object_is_one_scalar() {
        let result = fm(entry(#"{"policy":"weird"}"#), entry(#"{"policy":{"fill":"auto"}}"#),
                        entry(#"{"policy":{"fill":"click"}}"#, at: 101))
        XCTAssertEqual(result?.clash, true)
        XCTAssertEqual(rec(result)["policy"], j(#"{"fill":"click"}"#))
    }

    func test_scope_units_ai_flag_access_and_binding() {
        let base = entry(#"{"scope":{"origin":"https://bank.example"}}"#)
        let result = fm(base, entry(#"{"scope":{"origin":"https://bank.example","ai_agents":true}}"#),
                        entry(#"{"scope":{"origin":"https://login.bank.example"}}"#, at: 101))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(rec(result)["scope"], j(#"{"ai_agents":true,"origin":"https://login.bank.example"}"#))
        let clash = fm(base, entry(#"{"scope":{"origin":"https://a.example"}}"#),
                       entry(#"{"scope":{"origin":"https://b.example"}}"#, at: 101))
        XCTAssertEqual(clash?.clash, true)
        XCTAssertEqual(rec(clash)["scope"], j(#"{"origin":"https://b.example"}"#))
    }

    func test_item_title_payload_keys_and_collection_ids() {
        let base = item(payload: j(#"{"body":"x","extra":1}"#))
        let result = fm(base, item(payload: j(#"{"body":"x","extra":1}"#), set: #"{"title":"New"}"#),
                        item(at: 101, payload: j(#"{"body":"y","extra":1}"#), set: #"{"collection_ids":["c1"]}"#))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(rec(result)["title"], j(#""New""#))
        XCTAssertEqual(rec(result)["payload"], j(#"{"body":"y","extra":1}"#))
        XCTAssertEqual(rec(result)["collection_ids"], j(#"["c1"]"#))
    }

    func test_group_units_merge_as_one_value() {
        let groups: [(String, String, String, String)] = [
            ("card", "number", "last4", "holder"), ("bank_account", "account_number", "number_format", "holder"),
            ("ssh_key", "private_key", "public_key", "holder"), ("passkey", "credential_id", "private_key", "notes"),
        ]
        for (kind, first, second, outside) in groups {
            let basePayload: [String: JSONValue] = [first: .string("1"), second: .string("2"), outside: .string("Sam")]
            func p(_ changes: [String: JSONValue]) -> JSONValue {
                .object(basePayload.merging(changes) { _, new in new })
            }
            let base = item(kind, payload: p([:]))
            let insideVsOutside = fm(base, item(kind, payload: p([first: .string("L")])),
                                     item(kind, at: 101, payload: p([outside: .string("Alex")])))
            XCTAssertEqual(insideVsOutside?.clash, false, kind)
            XCTAssertEqual(rec(insideVsOutside)["payload"], p([first: .string("L"), outside: .string("Alex")]), kind)
            let bothInside = fm(base, item(kind, payload: p([first: .string("L")])),
                                item(kind, at: 101, payload: p([second: .string("R")])))
            XCTAssertEqual(bothInside?.clash, true, kind)  // two keys of one group: one unit changed on both sides
            XCTAssertEqual(rec(bothInside)["payload"], p([second: .string("R")]), kind)
        }
    }

    func test_passkey_notes_are_outside_the_group() {
        let basePayload = #""credential_id":"c","rp_id":"example.com""#
        let result = fm(item("passkey", payload: j(#"{\#(basePayload),"notes":""}"#)),
                        item("passkey", payload: j(#"{\#(basePayload),"notes":"n"}"#)),
                        item("passkey", at: 101, payload: j(#"{"credential_id":"c","rp_id":"login.example.com","notes":""}"#)))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(o(rec(result)["payload"])["notes"], j(#""n""#))
    }

    func test_fields_rows_in_a_typed_item_and_the_schema_follows() {
        let result = fm(item("login", payload: j(#"{"url":"u"}"#)), item("login", payload: j(#"{"url":"v"}"#)),
                        item("login", at: 101, payload: j(#"{"url":"u","fields":[{"name":"PIN","value":"1"}]}"#)))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(o(result?.wrapper)["schema"], JSONValue.int(2))
        let note = fm(item(), item(payload: j(#"{"body":"x","fields":[{"name":"a","value":"1"}]}"#)),
                      item(at: 101, set: #"{"title":"T"}"#))
        XCTAssertNotNil(note)
        XCTAssertEqual(o(note?.wrapper)["schema"], JSONValue.int(1))  // a note stays schema 1
    }

    private func doc(at updatedAt: Int64 = 100, att: String = "att-1", ref: String = "ref-1",
                     title: String = "Lease") -> JSONValue {
        let w = item("document", at: updatedAt, payload: j(#"{"attachment_id":"\#(att)","pages":1}"#),
                     set: #"{"title":"\#(title)"}"#)
        return with(w, #"{"attachment":{"ref":"\#(ref)"}}"#)
    }

    func test_document_file_unit_is_attachment_and_its_id() {
        let result = fm(doc(), doc(title: "Lease 2026"), doc(at: 101, att: "att-2", ref: "ref-2"))
        XCTAssertEqual(result?.clash, false)
        XCTAssertEqual(o(result?.wrapper)["attachment"], j(#"{"ref":"ref-2"}"#))
        XCTAssertEqual(o(rec(result)["payload"])["attachment_id"], j(#""att-2""#))
        XCTAssertEqual(rec(result)["title"], j(#""Lease 2026""#))
        let clash = fm(doc(), doc(att: "att-3", ref: "ref-3"), doc(at: 101, att: "att-2", ref: "ref-2"))
        XCTAssertEqual(clash?.clash, true)
        XCTAssertEqual(o(clash?.wrapper)["attachment"], j(#"{"ref":"ref-2"}"#))
    }

    // MARK: fallbacks: fieldMerge says nil (F4.2, F4.4)

    func test_not_mergeable_gives_none() {
        let cases = ["local-not-object", "ns-differs", "ns-not-syncable", "id-differs", "kind-differs",
                     "unknown-record-key", "unknown-wrapper-key", "attachment-on-a-note", "bad-schema",
                     "payload-not-object", "winner-neither", "base-other-ns"]
        for name in cases {
            var base: JSONValue? = entry(), local: JSONValue? = entry(#"{"label":"L"}"#)
            var remote: JSONValue = entry(#"{"password":"R"}"#, at: 101)
            var winner: JSONValue? = nil
            switch name {
            case "local-not-object": local = nil
            case "ns-differs": remote = item()
            case "ns-not-syncable":
                base = with(entry(), #"{"ns":"collection"}"#)
                local = with(entry(#"{"label":"L"}"#), #"{"ns":"collection"}"#)
                remote = with(remote, #"{"ns":"collection"}"#)
            case "id-differs": remote = withRecord(remote, #"{"id":"other"}"#)
            case "kind-differs": remote = withRecord(remote, #"{"kind":"app"}"#)
            case "unknown-record-key": remote = withRecord(remote, #"{"color":"red"}"#)
            case "unknown-wrapper-key": remote = with(remote, #"{"extra":1}"#)
            case "attachment-on-a-note":
                base = item(); local = item(set: #"{"title":"L"}"#)
                remote = with(item(at: 101), #"{"attachment":{"ref":"r"}}"#)
            case "bad-schema": remote = with(remote, #"{"schema":3}"#)
            case "payload-not-object":
                base = item(); local = item(set: #"{"title":"L"}"#)
                remote = withRecord(item(at: 101), #"{"payload":"text"}"#)
            case "winner-neither": winner = entry(#"{"label":"Z"}"#)
            case "base-other-ns": base = item()
            default: XCTFail(name)
            }
            XCTAssertNil(FieldMerge.fieldMerge(base: base, local: local, remote: remote, winner: winner ?? remote), name)
        }
    }

    // MARK: metadata merge (F4.7)

    func test_metadata_merge_only_for_timestamp_differences() {
        let local = entry(#"{"created_at":5}"#, at: 100), remote = entry(at: 105)
        let out = FieldMerge.metadataMerge(local: local, remote: remote, winner: remote)
        XCTAssertEqual(o(out)["updated_at"], JSONValue.int(105))
        XCTAssertEqual(o(o(out)["record"])["created_at"], JSONValue.int(5))
        XCTAssertEqual(o(o(out)["record"])["updated_at"], JSONValue.int(105))
        let other = entry(#"{"label":"b"}"#, at: 105)
        XCTAssertNil(FieldMerge.metadataMerge(local: entry(#"{"label":"a"}"#), remote: other, winner: other))
    }

    // MARK: through Engine.merge: vectors, counts, fallbacks

    func test_clean_merge_bumps_the_joined_vector_and_counts_merged() throws {
        let (out, loc, rem) = try pair(entry(#"{"notes":"n"}"#), LV, entry(#"{"password":"R"}"#, at: 101), RV, base: entry())
        XCTAssertTrue(out.copies.isEmpty)
        XCTAssertTrue(out.conflicts.isEmpty)
        XCTAssertEqual(out.merged.count, 1)
        XCTAssertEqual(out.merged.first?.0, loc)
        XCTAssertEqual(out.merged.first?.1, rem)
        XCTAssertEqual(out.upserts.count, 1)
        let up = try XCTUnwrap(out.upserts.first)
        XCTAssertEqual(up.vv, try VersionVector.bump([A: 4, B: 3], device: A))
        XCTAssertEqual(o(o(up.item)["record"])["notes"], j(#""n""#))
        XCTAssertEqual(o(o(up.item)["record"])["password"], j(#""R""#))
    }

    func test_merge_equal_to_the_winner_takes_the_join_without_a_bump() throws {
        let winner = entry(#"{"password":"R","notes":"n"}"#, at: 101)
        let (out, _, _) = try pair(entry(#"{"notes":"n"}"#), LV, winner, RV, base: entry())
        XCTAssertEqual(out.upserts.count, 1)
        let up = try XCTUnwrap(out.upserts.first)
        XCTAssertEqual(up.vv, [A: 4, B: 3])
        XCTAssertEqual(canon(up.item), canon(winner))
    }

    func test_clash_makes_a_copy_of_the_loser_and_keeps_merged_units() throws {
        let loser = entry(#"{"label":"L","notes":"n"}"#)
        let (out, loc, rem) = try pair(loser, LV, entry(#"{"label":"R"}"#, at: 101), RV, base: entry())
        XCTAssertEqual(out.conflicts.count, 1)
        XCTAssertEqual(out.conflicts.first?.0, loc)
        XCTAssertEqual(out.conflicts.first?.1, rem)
        XCTAssertTrue(out.merged.isEmpty)
        XCTAssertEqual(out.upserts.count, 1)
        let up = try XCTUnwrap(out.upserts.first)
        XCTAssertEqual(o(o(up.item)["record"])["label"], j(#""R""#))
        XCTAssertEqual(o(o(up.item)["record"])["notes"], j(#""n""#))
        XCTAssertEqual(out.copies.count, 1)
        let cp = try XCTUnwrap(out.copies.first)
        XCTAssertEqual(cp.vv, LV)
        XCTAssertEqual(o(o(cp.item)["record"])["label"], j(#""L""#))
        // The copy id is today's conflict copy id of the loser's content.
        XCTAssertEqual(cp.itemID, try ConflictCopy.id(itemID: ID, contentDigest: ConflictCopy.contentDigest(loser)))
    }

    /// Every way the engine falls back gives exactly today's outcome. (The desktop's "accept raises" case has no
    /// Swift counterpart: `accept` cannot throw.)
    func test_engine_fallbacks_are_todays_rule() throws {
        for why in ["no-bases", "no-device", "base-not-at-meet", "accept-false", "unmergeable"] {
            let localW = entry(#"{"notes":"n"}"#)
            var remoteW = entry(#"{"password":"R"}"#, at: 101)
            var baseVV: [String: Int64]?
            var bases = true
            var device: String? = A
            var accept: ((JSONValue) -> Bool)?
            switch why {
            case "no-bases": bases = false
            case "no-device": device = nil
            case "base-not-at-meet": baseVV = [A: 2, B: 2]
            case "accept-false": accept = { _ in false }
            default: remoteW = withRecord(remoteW, #"{"color":"red"}"#)
            }
            let (out, _, _) = try pair(localW, LV, remoteW, RV, base: entry(), baseVV: baseVV, device: device,
                                      accept: accept, bases: bases)
            XCTAssertEqual(out, try today(localW, remoteW), why)
            XCTAssertTrue(out.merged.isEmpty, why)
            XCTAssertEqual(out.copies.count, 1, why)
        }
    }

    func test_bump_overflow_falls_back_to_todays_rule() throws {
        let big: Int64 = (1 << 53) - 1
        let (out, _, _) = try pair(entry(#"{"notes":"n"}"#), [A: big, B: 2], entry(#"{"password":"R"}"#, at: 101),
                                  [A: 3, B: 3], base: entry(), baseVV: [A: 3, B: 2])
        XCTAssertTrue(out.merged.isEmpty)
        XCTAssertEqual(out.copies.count, 1)
    }

    func test_edit_versus_delete_and_other_namespaces_keep_todays_rule() throws {
        let loc = st(entry(#"{"notes":"n"}"#), LV)
        let gone = st(nil, RV, deleted: true)
        XCTAssertEqual(try Engine.merge(local: [ID: loc], remote: [gone], bases: [ID: [([A: 3, B: 2], entry())]], deviceID: A),
                       try Engine.merge(local: [ID: loc], remote: [gone]))
        let collL = j(#"{"ns":"collection","schema":1,"updated_at":100,"record":{"id":"\#(ID)","name":"a"}}"#)
        let collR = j(#"{"ns":"collection","schema":1,"updated_at":101,"record":{"id":"\#(ID)","name":"b"}}"#)
        let base = j(#"{"ns":"collection","schema":1,"updated_at":90,"record":{"id":"\#(ID)","name":"z"}}"#)
        let out = try Engine.merge(local: [ID: st(collL, LV)], remote: [st(collR, RV)],
                                   bases: [ID: [([A: 3, B: 2], base)]], deviceID: A)
        XCTAssertEqual(out, try today(collL, collR))
    }

    func test_equal_vectors_with_only_timestamps_differing_merge_metadata_without_a_copy() throws {
        let localW = entry(at: 100), remoteW = entry(#"{"created_at":20}"#, at: 105)
        let out = try Engine.merge(local: [ID: st(localW, LV)], remote: [st(remoteW, LV)], bases: [:], deviceID: A)
        XCTAssertTrue(out.copies.isEmpty)
        XCTAssertTrue(out.conflicts.isEmpty)
        XCTAssertTrue(out.merged.isEmpty)  // F4.7 is not counted as merged
        XCTAssertEqual(out.upserts.count, 1)
        let up = try XCTUnwrap(out.upserts.first)
        XCTAssertEqual(o(up.item)["updated_at"], JSONValue.int(105))
        XCTAssertEqual(o(o(up.item)["record"])["created_at"], JSONValue.int(10))
        XCTAssertEqual(up.vv, try VersionVector.bump(LV, device: A))  // differs from the winner: bumped
    }

    // MARK: guard 1: the pair (a peer knows a later change by this device)

    func test_a_peer_holding_a_later_change_of_this_device_turns_field_merge_off_for_the_pair() throws {
        // The remote knows A:5 while this device (A) holds A:4: this vault was rolled back; no bump, today's rule.
        let (out, _, _) = try pair(entry(#"{"notes":"n"}"#), [A: 4, B: 2], entry(#"{"password":"R"}"#, at: 101),
                                  [A: 5, B: 1], base: entry(), baseVV: [A: 4, B: 1])
        XCTAssertTrue(out.merged.isEmpty)
        XCTAssertEqual(out.copies.count, 1)
        XCTAssertEqual(out.upserts.first?.vv, [A: 5, B: 2])
    }

    // MARK: idempotence and symmetry

    func test_merging_again_changes_nothing() throws {
        let (out, loc, rem) = try pair(entry(#"{"notes":"n"}"#), LV, entry(#"{"password":"R"}"#, at: 101), RV, base: entry())
        let up = try XCTUnwrap(out.upserts.first)
        let bases: Engine.BaseCandidates = [ID: [([A: 3, B: 2], entry()), (LV, loc.item!), (RV, rem.item!)]]
        let again = try Engine.merge(local: [ID: up], remote: [rem], bases: bases, deviceID: A)
        XCTAssertTrue(again.upserts.isEmpty && again.copies.isEmpty && again.conflicts.isEmpty)
        XCTAssertEqual(try Engine.merge(local: [ID: up], remote: [up], bases: bases, deviceID: A),
                       try Engine.merge(local: [ID: up], remote: [up]))
    }

    func test_both_devices_reach_the_same_record_and_then_stop() throws {
        let left = entry(#"{"notes":"n","tags":["home","a"]}"#)
        let right = entry(#"{"password":"R","tags":["b"]}"#, at: 101)
        let bases: Engine.BaseCandidates = [ID: [([A: 3, B: 2], entry())]]
        let atA = try XCTUnwrap(try Engine.merge(local: [ID: st(left, LV)], remote: [st(right, RV)], bases: bases,
                                                 deviceID: A).upserts.first)
        let atB = try XCTUnwrap(try Engine.merge(local: [ID: st(right, RV)], remote: [st(left, LV)], bases: bases,
                                                 deviceID: B).upserts.first)
        XCTAssertEqual(canon(atA.item), canon(atB.item))
        // The two bumped vectors are concurrent with equal content: one more exchange joins them, no copy.
        let final = try Engine.merge(local: [ID: atA], remote: [atB], bases: bases, deviceID: A)
        XCTAssertTrue(final.copies.isEmpty && final.conflicts.isEmpty && final.merged.isEmpty)
        let joined = try XCTUnwrap(final.upserts.first)
        XCTAssertEqual(joined.vv, [A: 5, B: 4])
        XCTAssertTrue(try Engine.merge(local: [ID: joined], remote: [atB], bases: bases, deviceID: A).upserts.isEmpty)
    }

    /// Desktop `_UNIT_EDITS` / `_edited`: 1 to 3 unit edits of `base`, stamped `stamp`.
    private func edited(_ rng: inout SplitMix64, _ base: JSONValue, _ stamp: Int64) -> JSONValue {
        var wrapper = o(base)
        var record = o(wrapper["record"])
        let units = ["ai", "field", "fill", "history", "label", "notes", "origin", "password", "tags", "untag"]
        let count = rng.int(1...3)
        for unit in rng.sample(units, count) {
            let value = rng.pick(["x", "y", "zz", "w\(stamp)"])
            switch unit {
            case "label", "password", "notes":
                record[unit] = .string(value)
            case "tags":
                var tags = Set<String>()
                for t in a(record["tags"]) { if case .string(let s) = t { tags.insert(s) } }
                tags.insert(value)
                record["tags"] = .array(tags.sorted().map { JSONValue.string($0) })
            case "untag":
                record["tags"] = .array(Array(a(record["tags"]).dropFirst()))
            case "field":
                record["custom_fields"] = .array(a(record["custom_fields"])
                    + [JSONValue.object(["name": .string(value), "value": .string(value)])])
            case "fill":
                var policy = o(record["policy"])
                policy["fill"] = .string(value)
                record["policy"] = .object(policy)
            case "ai":
                var scope = o(record["scope"])
                scope["ai_agents"] = .bool(value == "x")
                record["scope"] = .object(scope)
            case "origin":
                var scope = o(record["scope"])
                scope["origin"] = .string("https://" + value + ".example")
                record["scope"] = .object(scope)
            default:  // history
                let newRow: JSONValue = .object(["changed_at": .int(Int64(value.count)), "password": .string(value)])
                record["password_history"] = .array([newRow] + a(record["password_history"]))
            }
        }
        record["updated_at"] = .int(stamp)
        wrapper["updated_at"] = .int(stamp)
        wrapper["record"] = .object(record)
        return .object(wrapper)
    }

    func test_random_pairs_are_symmetric_and_idempotent() throws {
        var rng = SplitMix64(seed: 20_261_201)
        var mergedClean = 0
        for _ in 0..<300 {
            let base = entry(#"{"tags":["home","a"],"custom_fields":[{"name":"PIN","value":"1"}]}"#)
            let leftStamp = Int64(rng.int(100...103))
            let left = edited(&rng, base, leftStamp)
            let rightStamp = Int64(rng.int(100...103))
            let right = edited(&rng, base, rightStamp)
            let cl = try XCTUnwrap(canon(left)), cr = try XCTUnwrap(canon(right))
            if cl == cr { continue }
            let lu = o(left)["updated_at"], ru = o(right)["updated_at"]
            var rightWins = cl.lexicographicallyPrecedes(cr)
            if case .int(let l)? = lu, case .int(let r)? = ru, l != r { rightWins = r > l }
            let win = rightWins ? right : left
            let one = FieldMerge.fieldMerge(base: base, local: left, remote: right, winner: win)
            let two = FieldMerge.fieldMerge(base: base, local: right, remote: left, winner: win)
            XCTAssertEqual(one == nil, two == nil)
            guard let one, let two else { continue }
            XCTAssertEqual(canon(one.wrapper), canon(two.wrapper))
            XCTAssertEqual(one.clash, two.clash)
            let same = FieldMerge.fieldMerge(base: base, local: one.wrapper, remote: one.wrapper, winner: one.wrapper)
            XCTAssertNotNil(same)
            XCTAssertEqual(canon(same?.wrapper), canon(one.wrapper))
            if one.clash { continue }
            mergedClean += 1
            // Every change of either side survives a clean merge.
            let merged = o(o(one.wrapper)["record"]), baseRecord = o(o(base)["record"])
            let skipped: Set<String> = ["updated_at", "created_at", "tags", "custom_fields", "password_history"]
            for side in [left, right] {
                for (key, value) in o(o(side)["record"]) where !skipped.contains(key) {
                    if canon(value) == canon(baseRecord[key]) { continue }
                    if case .object = value { continue }
                    XCTAssertEqual(canon(merged[key]), canon(value), key)
                }
            }
        }
        XCTAssertGreaterThan(mergedClean, 0)
    }
}
