import XCTest
import Foundation
@testable import LGKCore

/// Custom fields on every item kind (contract docs/superpowers/specs/2026-11-18-custom-fields-every-kind.md): the
/// note path's `payload.fields` on every typed kind but passkey (F1), wrapper schema 2 by record (F2), and the history
/// secret paths (F3).
final class CustomFieldsTests: XCTestCase {
    static let cid = "cccccccc-0000-4000-8000-00000000000c"

    /// The accepted `item` inputs of normalise/items.json, by kind (the first one of each kind).
    func acceptedInputs() throws -> [String: [String: JSONValue]] {
        guard case .object(let o) = try CanonicalJSON.parse(Array(Vectors.data("normalise/items.json"))),
              case .array(let rows)? = o["cases"] else { throw JSONError.syntax }
        var out: [String: [String: JSONValue]] = [:]
        for row in rows {
            let c = MergeVectors.obj(row)
            guard c["ns"] == .string("item"), c["error"] == .null, let name = MergeVectors.str(c["name"]), !name.contains("idna"),
                  case .object(let input)? = c["input"], case .string(let kind)? = input["kind"],
                  case .object(_)? = input["payload"], out[kind] == nil else { continue }
            out[kind] = input
        }
        // `app_login` until the shared vectors carry one.
        if out["app_login"] == nil { out["app_login"] = AppLoginTests.minimal }
        return out
    }

    func card() throws -> [String: JSONValue] {
        try XCTUnwrap(try acceptedInputs()["card"])
    }

    static func with(_ record: [String: JSONValue], fields: JSONValue?) -> JSONValue {
        var r = record
        var p = r["payload"]?.payloadObject ?? [:]
        p["fields"] = fields
        r["payload"] = .object(p)
        return .object(r)
    }

    static func row(_ name: String, _ value: String, hidden: Bool? = nil) -> JSONValue {
        var o: [String: JSONValue] = ["name": .string(name), "value": .string(value)]
        if let hidden { o["hidden"] = .bool(hidden) }
        return .object(o)
    }

    static func payload(_ v: JSONValue) -> [String: JSONValue] {
        guard case .object(let r) = v, case .object(let p)? = r["payload"] else { return [:] }
        return p
    }

    // MARK: F1

    func test_fieldKinds_are_every_typed_phone_kind_but_note_and_passkey() {
        XCTAssertEqual(Normalise.fieldKinds, ["card", "identity", "bookmark", "license", "purchase", "warranty", "subscription",
                                              "bank_account", "ssh_key", "api_key", "wifi", "app_login"])
    }

    func test_every_field_kind_accepts_fields_and_leaves_an_empty_list_out() throws {
        let inputs = try acceptedInputs()
        XCTAssertEqual(Set(inputs.keys).intersection(Normalise.fieldKinds), Normalise.fieldKinds, "a vector per kind")
        for kind in Normalise.fieldKinds.sorted() {
            let input = try XCTUnwrap(inputs[kind], kind)
            let plain = try Normalise.normalForm(ns: .item, record: .object(input))
            XCTAssertNil(Self.payload(plain)["fields"], kind)

            let filled = try Normalise.normalForm(ns: .item, record: Self.with(input, fields: .array([
                Self.row("PIN", "1234", hidden: true), Self.row("Branch", ""),
            ])))
            XCTAssertEqual(Self.payload(filled)["fields"], .array([
                .object(["name": .string("PIN"), "value": .string("1234"), "hidden": .bool(true)]),
                .object(["name": .string("Branch"), "value": .string(""), "hidden": .bool(false)]),
            ]), kind)
            XCTAssertEqual(Wrapper.schemaOf(ns: .item, record: filled), Wrapper.fieldsSchema, kind)
            guard case .object(let w) = Wrapper.make(ns: .item, record: filled) else { return XCTFail(kind) }
            XCTAssertEqual(w["schema"], .int(2), kind)

            // An empty list (and an explicit null) is the record without custom fields, byte for byte: schema 1.
            for empty: JSONValue in [.array([]), .null] {
                let cleared = try Normalise.normalForm(ns: .item, record: Self.with(input, fields: empty))
                XCTAssertEqual(try CanonicalJSON.encode(cleared, dialect: .utf8), try CanonicalJSON.encode(plain, dialect: .utf8), kind)
                XCTAssertEqual(Wrapper.schemaOf(ns: .item, record: cleared), Wrapper.schema, kind)
            }
            // The normal form is a fixed point.
            XCTAssertEqual(try Normalise.normalForm(ns: .item, record: filled), filled, kind)
        }
    }

    func test_limits_are_the_note_limits() throws {
        let card = try card()
        func normal(_ fields: JSONValue) throws -> JSONValue { try Normalise.normalForm(ns: .item, record: Self.with(card, fields: fields)) }
        func rejected(_ fields: JSONValue, _ why: String) {
            XCTAssertThrowsError(try normal(fields), why) { e in
                guard case .rejected? = e as? NormaliseError else { return XCTFail("\(why): \(e)") }
            }
        }
        let fifty = (0..<50).map { Self.row("f\($0)", "v") }
        XCTAssertNoThrow(try normal(.array(fifty)))
        rejected(.array(fifty + [Self.row("f50", "v")]), "51 rows")
        rejected(.array([Self.row("", "v")]), "empty name")
        XCTAssertNoThrow(try normal(.array([Self.row(String(repeating: "n", count: 100), "")])))
        rejected(.array([Self.row(String(repeating: "n", count: 101), "")]), "name of 101")
        XCTAssertNoThrow(try normal(.array([Self.row("n", String(repeating: "v", count: 4096))])))
        rejected(.array([Self.row("n", String(repeating: "v", count: 4097))]), "value of 4097")
        rejected(.array([.object(["name": .string("n"), "value": .string("v"), "type": .string("text")])]), "unknown row key")
        rejected(.array([.string("n")]), "row not an object")
        rejected(.object([:]), "not a list")
        // A missing hidden is false, as on a note.
        XCTAssertEqual(Self.payload(try normal(.array([Self.row("n", "v")])))["fields"],
                       .array([.object(["name": .string("n"), "value": .string("v"), "hidden": .bool(false)])]))
    }

    // MARK: F2

    func test_a_note_keeps_schema_1_with_fields() throws {
        let note = try XCTUnwrap(try acceptedInputs()["note"])
        let normal = try Normalise.normalForm(ns: .item, record: Self.with(note, fields: .array([Self.row("n", "v")])))
        XCTAssertEqual(Wrapper.schemaOf(ns: .item, record: normal), 1)
        // The note path still writes its empty list.
        XCTAssertEqual(Self.payload(try Normalise.normalForm(ns: .item, record: .object(note)))["fields"], .array([]))
    }

    func test_removing_every_field_returns_to_schema_1() throws {
        let card = try card()
        let with = try Normalise.normalForm(ns: .item, record: Self.with(card, fields: .array([Self.row("n", "v")])))
        XCTAssertEqual(Wrapper.schemaOf(ns: .item, record: with), 2)
        guard case .object(var r) = with, case .object(var p)? = r["payload"] else { return XCTFail() }
        p["fields"] = .array([]); r["payload"] = .object(p)
        let without = try Normalise.normalForm(ns: .item, record: .object(r))
        XCTAssertEqual(Wrapper.schemaOf(ns: .item, record: without), 1)
        guard case .object(let w) = Wrapper.make(ns: .item, record: without) else { return XCTFail() }
        XCTAssertEqual(w["schema"], .int(1))
    }

    func state(_ wrapper: JSONValue, id: String) throws -> ItemState {
        try ItemState(itemID: id, vv: [EngineTests.A: 1], deleted: false, deletedAt: nil, item: wrapper)
    }

    static func schema(_ wrapper: JSONValue, _ s: Int64) -> JSONValue {
        guard case .object(var o) = wrapper else { return wrapper }
        o["schema"] = .int(s)
        return .object(o)
    }

    func assertUpdateNeeded(_ body: () throws -> Void, _ why: String) {
        XCTAssertThrowsError(try body(), why) { XCTAssertEqual(($0 as? RecordError)?.reason, "update-needed", why) }
    }

    func test_receiving_an_item_takes_schema_1_and_2_and_asks_for_an_update_from_3() throws {
        let card = try card()
        let id = try XCTUnwrap(MergeVectors.str(card["id"]))
        let filled = try Normalise.normalForm(ns: .item, record: Self.with(card, fields: .array([Self.row("n", "v", hidden: true)])))
        let wrapper = Wrapper.make(ns: .item, record: filled)
        let (ns, record) = try Wrapper.unwrap(try state(wrapper, id: id), isCopy: false)
        XCTAssertEqual(ns, .item)
        XCTAssertEqual(record, filled)
        // A schema-2 wrapper is accepted whatever its record holds.
        let plain = try Normalise.normalForm(ns: .item, record: .object(card))
        XCTAssertNoThrow(try Wrapper.unwrap(try state(Self.schema(Wrapper.make(ns: .item, record: plain), 2), id: id), isCopy: false))
        // A schema-1 wrapper with fields is still read (an older peer never writes one, but nothing is lost).
        XCTAssertNoThrow(try Wrapper.unwrap(try state(Self.schema(wrapper, 1), id: id), isCopy: false))
        assertUpdateNeeded({ _ = try Wrapper.unwrap(try state(Self.schema(wrapper, 3), id: id), isCopy: false) }, "item schema 3")
    }

    func test_other_namespaces_still_take_schema_1_only() throws {
        let id = "dddddddd-0000-4000-8000-00000000000d"
        let entry: JSONValue = .object(["id": .string(id), "kind": .string("web"), "updated_at": .int(5)])
        assertUpdateNeeded({ _ = try Wrapper.unwrap(try state(Self.schema(Wrapper.make(ns: .entry, record: entry), 2), id: id), isCopy: false) },
                           "entry schema 2")
        let licence = Self.schema(Wrapper.make(ns: .license, record: .object([:])), 2)
        assertUpdateNeeded({ _ = try Wrapper.unwrap(try state(licence, id: License.idPrefix + "x"), isCopy: false) }, "licence schema 2")
        let heir = Self.schema(Wrapper.make(ns: .heir, record: .object(["created": .int(1)])), 2)
        assertUpdateNeeded({ _ = try Wrapper.unwrap(try state(heir, id: Heir.stateID), isCopy: false) }, "plan schema 2")
        let collection = Self.schema(CollectionStates.wrapper(.object(["updated_at": .int(1)])), 2)
        assertUpdateNeeded({ _ = try CollectionStates.unwrap(try state(collection, id: CollectionStates.catalogPrefix + Self.cid), isCopy: false) },
                           "collection schema 2")
        // Entries keep schema 1 even when they carry custom fields.
        XCTAssertEqual(Wrapper.schemaOf(ns: .entry, record: .object(["kind": .string("web"),
                                                                       "custom_fields": .array([Self.row("n", "v")])])), 1)
    }

    func test_a_shared_collection_item_with_fields_travels_as_schema_2() throws {
        var card = try card()
        card["collection_ids"] = .array([.string(Self.cid)])
        let record = Self.with(card, fields: .array([Self.row("Door code", "4321", hidden: true)]))
        let wrapper = try ShareView.wrapper(record, collectionID: Self.cid)
        guard case .object(let w) = wrapper else { return XCTFail() }
        XCTAssertEqual(w["schema"], .int(2))
        let id = try XCTUnwrap(MergeVectors.str(card["id"]))
        let received = try ShareView.checkIncoming(try state(wrapper, id: id), collectionID: Self.cid)
        XCTAssertEqual(Self.payload(received)["fields"],
                       .array([.object(["name": .string("Door code"), "value": .string("4321"), "hidden": .bool(true)])]))
        assertUpdateNeeded({ _ = try ShareView.checkIncoming(try state(Self.schema(wrapper, 3), id: id), collectionID: Self.cid) },
                           "share schema 3")
    }

    // MARK: F3

    func test_fields_are_history_secrets_on_every_typed_kind() {
        for kind in Normalise.fieldKinds.union(["note"]) {
            XCTAssertTrue(ItemHistory.isSecret("payload.fields", kind: kind), kind)
        }
        XCTAssertTrue(ItemHistory.isSecret("custom_fields", kind: "web"))
        XCTAssertFalse(ItemHistory.isSecret("payload.fields", kind: "web"))
    }
}

private extension JSONValue {
    var payloadObject: [String: JSONValue]? { if case .object(let o) = self { return o }; return nil }
}
