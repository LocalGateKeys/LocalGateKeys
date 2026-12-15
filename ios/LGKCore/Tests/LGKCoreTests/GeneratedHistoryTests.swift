import XCTest
@testable import LGKCore

/// Recently generated passwords (contract 2026-12-01, G1, G2, G11): the shared vectors in
/// `tests/vectors/generated_history` (also read by the Python and Kotlin tests) and the `LocalData` field.
final class GeneratedHistoryTests: XCTestCase {
    private func doc(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: Vectors.shared("generated_history/\(name)"))
        guard let o = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return o
    }

    private func entries(_ raw: Any?) throws -> [GeneratedHistory.Entry] {
        let rows = try XCTUnwrap(raw as? [Any])
        let data = try JSONSerialization.data(withJSONObject: rows)
        return GeneratedHistory.decodeList(data)
    }

    private func int64(_ raw: Any?) throws -> Int64 {
        try XCTUnwrap((raw as? NSNumber)?.int64Value)
    }

    func test_prune_vectors() throws {
        let cases = try XCTUnwrap(try doc("prune.json")["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 12)
        for c in cases {
            let name = c["name"] as? String ?? "?"
            let now = try int64(c["now"])
            let saved = try XCTUnwrap(c["saved_passwords"] as? [String], name)
            let expected = try XCTUnwrap(c["expected_ids"] as? [String], name)
            let pruned = GeneratedHistory.prune(try entries(c["entries"]), now: now, savedPasswords: saved)
            XCTAssertEqual(pruned.map(\.id), expected, name)
        }
    }

    func test_add_vectors() throws {
        let cases = try XCTUnwrap(try doc("add.json")["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 8)
        for c in cases {
            let name = c["name"] as? String ?? "?"
            let now = try int64(c["now"])
            let saved = try XCTUnwrap(c["saved_passwords"] as? [String], name)
            let add = try XCTUnwrap(c["add"] as? [String: Any], name)
            let value = try XCTUnwrap(add["value"] as? String, name)
            let id = try XCTUnwrap(add["id"] as? String, name)
            let result = GeneratedHistory.adding(value: value, origin: add["origin_input"] as? String,
                                                 label: add["label_input"] as? String, id: id, now: now,
                                                 to: try entries(c["entries"]), savedPasswords: saved)
            XCTAssertEqual(result, try entries(c["expected"]), name)
        }
    }

    func test_origin_vectors() throws {
        let rows = try XCTUnwrap(try doc("add.json")["origins"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(rows.count, 10)
        for row in rows {
            let input = try XCTUnwrap(row["input"] as? String)
            XCTAssertEqual(GeneratedHistory.canonicalOrigin(input), row["expected"] as? String, input.debugDescription)
        }
        XCTAssertNil(GeneratedHistory.canonicalOrigin(nil))
    }

    func test_new_ids_are_valid_and_random() {
        let a = GeneratedHistory.newID(SystemRandomSource())
        let b = GeneratedHistory.newID(SystemRandomSource())
        XCTAssertTrue(GeneratedHistory.isValidID(a))
        XCTAssertTrue(GeneratedHistory.isValidID(b))
        XCTAssertNotEqual(a, b)
    }

    func test_wrong_type_reads_as_empty_list() {
        XCTAssertEqual(GeneratedHistory.decodeList(Data(#"{"schema": 1}"#.utf8)), [])
        XCTAssertEqual(GeneratedHistory.decodeList(Data("42".utf8)), [])
        XCTAssertEqual(GeneratedHistory.decodeList(Data("not json".utf8)), [])
    }

    func test_offer_entry_needs_exact_origin_within_a_day() {
        let now: Int64 = 1_800_000_000
        let list = [
            GeneratedHistory.Entry(id: "0000000000000001", value: "a", createdAt: now - 86_401, origin: "https://example.com"),
            GeneratedHistory.Entry(id: "0000000000000002", value: "b", createdAt: now - 10, origin: "https://www.example.com"),
            GeneratedHistory.Entry(id: "0000000000000003", value: "c", createdAt: now - 20, label: "https://example.com"),
        ]
        XCTAssertNil(GeneratedHistory.offerEntry(list, origin: "https://example.com", now: now))
        XCTAssertEqual(GeneratedHistory.offerEntry(list, origin: "https://www.example.com", now: now)?.id, "0000000000000002")
        let fresh = list + [GeneratedHistory.Entry(id: "0000000000000004", value: "d", createdAt: now - 86_400,
                                                   origin: "https://example.com")]
        XCTAssertEqual(GeneratedHistory.offerEntry(fresh, origin: "https://example.com", now: now)?.id, "0000000000000004")
    }

    func test_saved_passwords_are_live_logins_only() throws {
        var snapshot = StoreSnapshot()
        snapshot.records["a"] = Wrapper.make(ns: .entry, record: .object(["id": .string("a"), "password": .string("pw-live")]))
        snapshot.records["b"] = Wrapper.make(ns: .entry, record: .object(["id": .string("b"), "password": .string("pw-gone")]))
        snapshot.records["c"] = Wrapper.make(ns: .item, record: .object(["id": .string("c"), "kind": .string("note"),
                                                                          "password": .string("pw-note")]))
        snapshot.meta["b"] = SyncMeta(digest: nil, body: nil, updatedAt: 1, vv: [:], deleted: true, deletedAt: 1)
        XCTAssertEqual(GeneratedHistory.savedPasswords(in: snapshot), ["pw-live"])
    }

    // MARK: - LocalData

    func test_local_data_round_trips_under_generated_history() throws {
        let entry = GeneratedHistory.Entry(id: "00000000000000aa", value: "Gen-1", createdAt: 1_800_000_000,
                                           origin: "https://example.com")
        let data = LocalData(generatedHistory: [entry])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let json = try encoder.encode(data)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        let rows = try XCTUnwrap(object["generated_history"] as? [[String: Any]])
        XCTAssertEqual(Set(rows[0].keys), ["id", "value", "created_at", "origin"])
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: json).generatedHistory, [entry])
    }

    func test_local_data_without_the_key_or_with_a_bad_value_reads_empty() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: try encoder.encode(LocalData())) as? [String: Any])
        object["generated_history"] = nil
        var json = try JSONSerialization.data(withJSONObject: object)
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: json).generatedHistory, [])
        object["generated_history"] = ["schema": 1]
        json = try JSONSerialization.data(withJSONObject: object)
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: json).generatedHistory, [])
        object["generated_history"] = [["id": "00000000000000aa", "value": "ok", "created_at": 5],
                                       ["id": "bad", "value": "x", "created_at": 5]]
        json = try JSONSerialization.data(withJSONObject: object)
        XCTAssertEqual(try JSONDecoder().decode(LocalData.self, from: json).generatedHistory.map(\.id), ["00000000000000aa"])
    }

    func test_validated_drops_malformed_rows_and_keeps_twenty() throws {
        var rows = (1...25).map { i in
            GeneratedHistory.Entry(id: "00000000000000" + String(format: "%02x", i), value: "v\(i)", createdAt: Int64(i))
        }
        rows.append(GeneratedHistory.Entry(id: "BAD", value: "x", createdAt: 100))
        let valid = try LocalData(generatedHistory: rows).validated()
        XCTAssertEqual(valid.generatedHistory.count, GeneratedHistory.maxEntries)
        XCTAssertEqual(valid.generatedHistory.first?.id, "0000000000000019")
    }
}
