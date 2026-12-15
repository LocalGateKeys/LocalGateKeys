import XCTest
import AppShared
@testable import LocalGateKeys

/// Custom fields in the editor and the detail screen (contract docs/superpowers/specs/2026-11-18-custom-fields-every-kind.md
/// F4): every kind, rows load and survive a save, drafts keep them, limits show inline.
@MainActor
final class EditorCustomFieldsTests: XCTestCase {
    let clock = TestClock(1_800_000_000)

    func editor(_ store: MemoryStore, item: VaultItem? = nil, kind: EditorKind) -> EditorModel {
        EditorModel(store: store, pro: ProModel(purchases: FakePurchases(), licenseKeys: [:]), editing: item, kind: kind,
                    clock: clock, random: CountingRandom(), background: FakeBackgroundTasks())
    }

    /// A valid form per kind: the new kinds' samples, plus the four first ones.
    static let samples: [EditorKind: [String: String]] = EditorKindsTests.samples.merging([
        .web: ["label": "Shop", "origin": "https://shop.example", "username": "ann", "password": "pw"],
        .appLogin: ["title": "Chat", "app": "Chat", "username": "ann", "password": "pw"],
        .note: ["title": "Cabin"],
        .card: ["title": "Visa", "number": "4111 1111 1111 1111"],
        .identity: ["title": "Me", "name": "Ann"],
    ]) { a, _ in a }

    func add(_ e: EditorModel, _ name: String, _ value: String, hidden: Bool = true) {
        e.addCustomField()
        let id = e.customFields.last!.id
        e.updateCustomField(id) { $0.name = name; $0.value = value; $0.hidden = hidden }
    }

    func saved(_ store: MemoryStore, kind: EditorKind) throws -> (VaultItem, [String: JSONValue]) {
        let item = try XCTUnwrap(VaultItem.items(from: store.snapshot).first { $0.kind == kind.rawValue }, kind.rawValue)
        guard case .object(let w)? = store.snapshot.records[item.id] else { throw CocoaError(.coderInvalidValue) }
        return (item, w)
    }

    static func rows(_ kind: EditorKind, _ record: [String: JSONValue]) -> JSONValue? {
        kind == .web ? record["custom_fields"] : record["payload"]?.objectValue?["fields"]
    }

    func test_every_kind_saves_its_rows_where_its_platform_reads_them() throws {
        XCTAssertEqual(Set(Self.samples.keys), Set(EditorKind.allCases), "a sample per kind")
        for kind in EditorKind.allCases {
            let store = MemoryStore(snapshot([]))
            let e = editor(store, kind: kind)
            for (k, v) in Self.samples[kind]! { e.set(k, v) }
            add(e, "PIN", "1234")
            add(e, " Branch ", "Main street", hidden: false)
            e.addCustomField()   // an empty row is never saved
            XCTAssertEqual(e.save(), .saved, "\(kind): \(e.error ?? "")")
            let (item, wrapper) = try saved(store, kind: kind)
            XCTAssertEqual(Self.rows(kind, item.record), .array([
                .object(["name": .string("PIN"), "value": .string("1234"), "hidden": .bool(true)]),
                .object(["name": .string("Branch"), "value": .string("Main street"), "hidden": .bool(false)]),
            ]), "\(kind)")
            // F2: a typed kind (not a note) with rows is published as schema 2; logins and notes stay 1.
            XCTAssertEqual(wrapper["schema"], .int(kind == .web || kind == .note ? 1 : 2), "\(kind)")

            // Reopened: the rows load, and saving untouched changes nothing.
            let again = editor(store, item: item, kind: kind)
            XCTAssertEqual(again.customFields.map(\.name), ["PIN", "Branch"], "\(kind)")
            XCTAssertEqual(again.customFields.map(\.hidden), [true, false], "\(kind)")
            XCTAssertFalse(again.customFieldsChanged)
            XCTAssertEqual(again.save(), .unchanged, "\(kind)")

            // Removing every row brings a typed item back to schema 1 (an empty list is left out; a note keeps `[]`).
            let third = editor(store, item: try saved(store, kind: kind).0, kind: kind)
            for f in third.customFields { third.removeCustomField(f.id) }
            XCTAssertEqual(third.save(), .saved, "\(kind): \(third.error ?? "")")
            let (cleared, clearedWrapper) = try saved(store, kind: kind)
            XCTAssertEqual(clearedWrapper["schema"], .int(1), "\(kind)")
            switch kind {
            case .web: XCTAssertEqual(cleared.record["custom_fields"], .array([]))
            case .note: XCTAssertEqual(Self.rows(kind, cleared.record), .array([]))
            default: XCTAssertNil(Self.rows(kind, cleared.record), "\(kind)")
            }
        }
    }

    func test_editing_other_fields_keeps_the_rows() throws {
        let store = MemoryStore(snapshot([]))
        let e = editor(store, kind: .card)
        for (k, v) in Self.samples[.card]! { e.set(k, v) }
        add(e, "PIN", "1234")
        XCTAssertEqual(e.save(), .saved, e.error ?? "")
        let again = editor(store, item: try saved(store, kind: .card).0, kind: .card)
        again.set("title", "Visa gold")
        XCTAssertEqual(again.save(), .saved, again.error ?? "")
        let (item, _) = try saved(store, kind: .card)
        XCTAssertEqual(item.title, "Visa gold")
        XCTAssertEqual(Self.rows(.card, item.record),
                       .array([.object(["name": .string("PIN"), "value": .string("1234"), "hidden": .bool(true)])]))
    }

    func test_a_login_row_without_hidden_loads_hidden() throws {
        var r = webLogin
        if case .object(var o) = r {
            o["custom_fields"] = .array([.object(["name": .string("Q"), "value": .string("A")])]); r = .object(o)
        }
        let item = VaultItem.items(from: snapshot([r]))[0]
        let e = editor(MemoryStore(snapshot([r])), item: item, kind: .web)
        XCTAssertEqual(e.customFields.map(\.hidden), [true])
        XCTAssertFalse(e.customFieldsChanged)
    }

    func test_limits_show_inline_and_refuse_the_save() throws {
        let store = MemoryStore(snapshot([]))
        let e = editor(store, kind: .card)
        for (k, v) in Self.samples[.card]! { e.set(k, v) }
        add(e, "", "value only")
        let noName = e.customFields.last!.id
        add(e, String(repeating: "n", count: 101), "v")
        let longName = e.customFields.last!.id
        add(e, "n", String(repeating: "v", count: 4097))
        let longValue = e.customFields.last!.id
        XCTAssertEqual(e.save(), .invalid)
        XCTAssertEqual(store.commits, 0)
        XCTAssertEqual(e.customFieldErrors[noName], "Give this field a name")
        XCTAssertEqual(e.customFieldErrors[longName], "Name is longer than 100 characters")
        XCTAssertEqual(e.customFieldErrors[longValue], "Value is longer than \(4096.formatted()) characters")  // grouped as the region writes numbers
        XCTAssertEqual(e.error, "Give this field a name")
        // Editing a row clears its error.
        e.updateCustomField(noName) { $0.name = "Note" }
        XCTAssertNil(e.customFieldErrors[noName])

        // At most 50: the 51st cannot be added.
        let many = editor(MemoryStore(snapshot([])), kind: .wifi)
        for i in 0..<50 { add(many, "f\(i)", "v") }
        XCTAssertFalse(many.canAddCustomField)
        many.addCustomField()
        XCTAssertEqual(many.customFields.count, 50)
        XCTAssertEqual(many.customFieldsError, "At most 50 custom fields")
        // Exactly at the limits saves.
        let edge = editor(MemoryStore(snapshot([])), kind: .card)
        for (k, v) in Self.samples[.card]! { edge.set(k, v) }
        add(edge, String(repeating: "n", count: 100), String(repeating: "v", count: 4096))
        XCTAssertEqual(edge.save(), .saved, edge.error ?? "")
    }

    func test_drafts_keep_the_rows_and_old_drafts_still_decode() throws {
        let store = MemoryStore(snapshot([]))
        let e = editor(store, kind: .card)
        e.set("title", "Visa")
        add(e, "PIN", "1234")
        XCTAssertTrue(e.formChanged)
        let d = e.draft(now: 1_800_000_000)
        let back = try EditorDraftStore.decode(try EditorDraftStore.encode(d))
        XCTAssertEqual(back, d)
        XCTAssertEqual(back.customFields?.map(\.name), ["PIN"])

        let restored = editor(store, kind: .card)
        restored.restore(back.values, customFields: back.customFields)
        XCTAssertEqual(restored.customFields, e.customFields)

        // A draft written before custom fields has no key: it decodes, and restoring it keeps the item's rows.
        let old = Array(#"{"base_hash":null,"created_at":1800000000,"item_id":null,"kind":"card","v":1,"values":{"title":"Visa"}}"#.utf8)
        let oldDraft = try EditorDraftStore.decode(old)
        XCTAssertNil(oldDraft.customFields)
        restored.restore(oldDraft.values, customFields: oldDraft.customFields)
        XCTAssertEqual(restored.customFields.map(\.name), ["PIN"])

        // Only rows changed: still a draft worth keeping.
        let rowsOnly = editor(store, kind: .bookmark)
        XCTAssertFalse(rowsOnly.formChanged)
        add(rowsOnly, "Login hint", "x")
        XCTAssertTrue(rowsOnly.formChanged)
    }

    func test_detail_shows_custom_fields_for_logins_and_typed_kinds() {
        var login = webLogin
        if case .object(var o) = login {
            o["custom_fields"] = .array([.object(["name": .string("Security answer"), "value": .string("Blue")]),
                                         .object(["name": .string("Account no"), "value": .string("42"), "hidden": .bool(false)])])
            login = .object(o)
        }
        let clip = SecretClipboard(pasteboard: FakePasteboard(), clock: TestClock(0))
        let m = ItemDetailModel(item: VaultItem.items(from: snapshot([login]))[0], clipboard: clip, clock: TestClock(0))
        XCTAssertEqual(m.fields.first { $0.label == "Security answer" }?.isSecret, true, "no hidden key: hidden")
        XCTAssertEqual(m.fields.first { $0.label == "Account no" }?.isSecret, false)

        var typed = card
        if case .object(var o) = typed, case .object(var p)? = o["payload"] {
            p["fields"] = .array([.object(["name": .string("Door code"), "value": .string("1234"), "hidden": .bool(true)])])
            o["payload"] = .object(p); typed = .object(o)
        }
        let t = ItemDetailModel(item: VaultItem.items(from: snapshot([typed]))[0], clipboard: clip, clock: TestClock(0))
        XCTAssertEqual(t.fields.first { $0.label == "Door code" }?.isSecret, true)
    }
}
