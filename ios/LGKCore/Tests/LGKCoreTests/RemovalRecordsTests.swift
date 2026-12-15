import XCTest
import Foundation
@testable import LGKCore

/// Removal records v2 (`RemovalRecords`, desktop `sync/removal_records.py`) and the same-epoch keyring drop
/// (`Keyring.dropMembers`, desktop `keyring.drop_members`). Mirrors `tests/test_removal_records.py`,
/// `tests/test_removal_records_state.py` (apply / trusted signers) and the record and keyring-drop parts of
/// `tests/test_sync_vectors.py`. CryptoKit's Ed25519 signatures are randomized, so a record written here is compared
/// with the vector without its `sig`, and the `sig` is verified instead.
final class RemovalRecordsTests: XCTestCase {
    static let group = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"
    static let otherGroup = "e6a1c2d4-7b30-4c58-9f12-0a8d5b3c6e71"
    static let t: Int64 = 1_790_000_600

    // MARK: helpers

    static func ids() -> [String: String] { ["A": KeyringTests.A, "B": KeyringTests.B, "C": KeyringTests.C] }

    static func signers(_ names: String...) throws -> [String: [UInt8]] {
        var out: [String: [UInt8]] = [:]
        for n in names { let i = try KeyringTests.identity(n); out[i.deviceID] = i.signingPublicKey }
        return out
    }

    static func record(_ signer: String, _ device: String, kind: String = "drop", epoch: Int64 = 1,
                       group: String = group, now: Int64 = t) throws -> [UInt8] {
        try RemovalRecords.make(identity: try KeyringTests.identity(signer), kind: kind, groupID: group,
                                deviceID: ids()[device] ?? device, epoch: epoch, issuedAt: now)
    }

    func code(_ f: () throws -> Any) -> String? {
        do { _ = try f(); return nil } catch let e as RemovalRecordError { return e.code } catch let e as KeyringError {
            return e.reason
        } catch { return "other: \(error)" }
    }

    /// The record `raw` as an object, re-encoded after `change`.
    static func edited(_ raw: [UInt8], _ change: (inout [String: JSONValue]) -> Void) throws -> [UInt8] {
        var o = KeyringTests.obj(try CanonicalJSON.parse(raw))
        change(&o)
        return try CanonicalJSON.encode(.object(o), dialect: .utf8)
    }

    static func vectors() throws -> [String: Any] { try Vectors.json("removal/records.json") }
    static func b64(_ s: Any?) -> [UInt8] { Array(Data(base64Encoded: s as! String)!) }
    static func b64s(_ a: Any?) -> [[UInt8]] { (a as! [String]).map { b64($0) } }
    static func enc(_ raw: [UInt8]) -> String { Data(raw).base64EncodedString() }

    // MARK: records

    func test_make_then_verify_round_trip() throws {
        for (kind, epoch) in [("drop", Int64(1)), ("lost", Int64(2))] {
            let raw = try Self.record("A", "C", kind: kind, epoch: epoch)
            XCTAssertEqual(try CanonicalJSON.encode(try CanonicalJSON.parse(raw), dialect: .utf8), raw)
            XCTAssertLessThanOrEqual(raw.count, RemovalRecords.maxRecordBytes)
            let rec = try RemovalRecords.verify(raw, groupID: Self.group, signers: try Self.signers("A", "B"))
            XCTAssertEqual(rec, RemovalRecord(kind: kind, groupID: Self.group, deviceID: KeyringTests.C, epoch: epoch,
                                              signer: KeyringTests.A, issuedAt: Self.t, raw: raw))
            XCTAssertEqual(try RemovalRecords.parse(raw), rec)
        }
    }

    func test_verify_rejects_self_signed() throws {
        let a = try KeyringTests.identity("A")
        let body = RemovalRecords.body(kind: "drop", groupID: Self.group, deviceID: a.deviceID, epoch: 1, signer: a.deviceID,
                                       issuedAt: Self.t)
        let sig = try a.sign(RemovalRecords.label + (try CanonicalJSON.encode(.object(body), dialect: .utf8)))
        var full = body; full["sig"] = .string(Base64.encode(sig))
        let raw = try CanonicalJSON.encode(.object(full), dialect: .utf8)
        XCTAssertEqual(code { try RemovalRecords.verify(raw, groupID: Self.group, signers: try Self.signers("A", "B")) },
                       "self-signed")
        XCTAssertEqual(code { try RemovalRecords.make(identity: a, kind: "drop", groupID: Self.group, deviceID: a.deviceID,
                                                      epoch: 1, issuedAt: Self.t) }, "self-signed")
    }

    func test_verify_rejects_unknown_signer() throws {
        XCTAssertEqual(code { try RemovalRecords.verify(try Self.record("A", "C"), groupID: Self.group,
                                                        signers: try Self.signers("B")) }, "unknown-signer")
    }

    func test_verify_rejects_wrong_group() throws {
        XCTAssertEqual(code { try RemovalRecords.verify(try Self.record("A", "C", group: Self.otherGroup), groupID: Self.group,
                                                        signers: try Self.signers("A")) }, "wrong-group")
    }

    func test_verify_rejects_bad_signature() throws {
        let flipped = try Self.edited(try Self.record("A", "C")) { o in
            var sig = try! Base64.decodeStrict(KeyringTests.str(o["sig"]))
            sig[0] ^= 1
            o["sig"] = .string(Base64.encode(sig))
        }
        XCTAssertEqual(code { try RemovalRecords.verify(flipped, groupID: Self.group, signers: try Self.signers("A")) },
                       "bad-signature")
        // Signed by B but naming A as the signer.
        let b = try KeyringTests.identity("B")
        let body = RemovalRecords.body(kind: "drop", groupID: Self.group, deviceID: KeyringTests.C, epoch: 1,
                                       signer: KeyringTests.A, issuedAt: Self.t)
        var full = body
        full["sig"] = .string(Base64.encode(try b.sign(RemovalRecords.label + (try CanonicalJSON.encode(.object(body), dialect: .utf8)))))
        let forged = try CanonicalJSON.encode(.object(full), dialect: .utf8)
        XCTAssertEqual(code { try RemovalRecords.verify(forged, groupID: Self.group, signers: try Self.signers("A", "B")) },
                       "bad-signature")
    }

    func test_verify_rejects_oversize() throws {
        let raw = try Self.record("A", "C")
        let big = Array(raw.dropLast()) + [UInt8](repeating: 0x20, count: RemovalRecords.maxRecordBytes + 1 - raw.count) + [0x7D]
        XCTAssertEqual(big.count, 4097)
        XCTAssertEqual(code { try RemovalRecords.verify(big, groupID: Self.group, signers: try Self.signers("A")) }, "malformed")
    }

    func test_parse_rejects_bad_shapes() throws {
        let raw = try Self.record("A", "C")
        let changes: [(String, JSONValue)] = [
            ("format", .int(1)), ("kind", .string("gone")), ("epoch", .int(0)), ("epoch", .bool(true)),
            ("epoch", .string("1")), ("issued_at", .int(-1)), ("device_id", .string("not an id")), ("extra", .int(1)),
        ]
        for (key, value) in changes {
            let bad = try Self.edited(raw) { $0[key] = value }
            XCTAssertEqual(code { try RemovalRecords.parse(bad) }, "malformed", "\(key) = \(value)")
        }
        // A float epoch (1.0) is not an integer.
        let text = String(decoding: raw, as: UTF8.self).replacingOccurrences(of: "\"epoch\":1,", with: "\"epoch\":1.0,")
        XCTAssertEqual(code { try RemovalRecords.parse(Array(text.utf8)) }, "malformed")
    }

    func test_parse_rejects_non_canonical_bytes() throws {
        let raw = try Self.record("A", "C")
        let text = String(decoding: raw, as: UTF8.self)
        let pretty = try JSONSerialization.data(withJSONObject: try JSONSerialization.jsonObject(with: Data(raw)),
                                                options: [.prettyPrinted, .sortedKeys])
        let bads: [[UInt8]] = [raw + [0x0A], Array(pretty), [], Array("[]".utf8),
                               Array(raw.dropLast()) + Array(",\"epoch\":1}".utf8), Array((" " + text).utf8)]
        for bad in bads { XCTAssertEqual(code { try RemovalRecords.parse(bad) }, "malformed") }
    }

    // MARK: merge

    func merge(_ known: [[UInt8]], _ incoming: [[UInt8]], _ signers: [String: [UInt8]],
               noteRemoved: Set<String> = []) -> RemovalRecords.Merged {
        RemovalRecords.merge(known: known, incoming: incoming, groupID: Self.group, signers: signers,
                             noteRemoved: noteRemoved)
    }

    static func pair(_ a: String, _ b: String) -> [String] { [a, b].sorted() }
    static func pairs(_ m: RemovalRecords.Merged) -> [[String]] { m.conflicts.map { [$0.0, $0.1] } }

    func test_merge_keeps_one_per_device_whatever_the_order() throws {
        let first = try Self.record("A", "C"), second = try Self.record("B", "C", kind: "lost", epoch: 2)
        let ab = try Self.signers("A", "B")
        var m = merge([first], [second], ab)
        XCTAssertEqual(m.kept, [first]); XCTAssertEqual(m.new, [])
        // Two new records for one device: the one whose (signer, bytes) sorts first (A's), in any order.
        XCTAssertLessThan(KeyringTests.A, KeyringTests.B)
        for batch in [[second, first], [first, second]] {
            m = merge([], batch, ab)
            XCTAssertEqual(m.kept, [first]); XCTAssertEqual(m.new.map(\.deviceID), [KeyringTests.C])
        }
        // Replaying a known record changes nothing.
        m = merge([first], [first], try Self.signers("A"))
        XCTAssertEqual(m.kept, [first]); XCTAssertEqual(m.new, [])
    }

    func test_merge_accepts_the_mirror_of_a_known_record_as_a_conflict() throws {
        let aDropsB = try Self.record("A", "B"), bDropsA = try Self.record("B", "A")
        for (known, incoming) in [([bDropsA], aDropsB), ([aDropsB], bDropsA)] {
            let m = merge(known, [incoming], try Self.signers("A", "B"))
            XCTAssertEqual(m.kept, known + [incoming]); XCTAssertEqual(m.new.map(\.raw), [incoming])
            XCTAssertEqual(m.refused, [])
            XCTAssertEqual(Self.pairs(m), [Self.pair(KeyringTests.A, KeyringTests.B)])
        }
        // Not a mirror: B's known removal of C does not let C's removal of A in.
        let cDropsA = try Self.record("C", "A")
        let m = merge([try Self.record("B", "C")], [cDropsA], try Self.signers("A", "B", "C"))
        XCTAssertEqual(m.new, []); XCTAssertEqual(m.refused.map(\.raw), [cDropsA])
    }

    func test_merge_refuses_record_signed_by_removed_device() throws {
        let aDropsB = try Self.record("A", "B"), bDropsC = try Self.record("B", "C")
        let m = merge([aDropsB], [bDropsC], try Self.signers("A", "B"))
        XCTAssertEqual(m.kept, [aDropsB]); XCTAssertEqual(m.new, [])
        let rec = try RemovalRecords.parse(bDropsC)
        XCTAssertEqual(code { try RemovalRecords.checkSignerNotRemoved(rec, kept: [try RemovalRecords.parse(aDropsB)]) },
                       "removed-signer")
    }

    func test_merge_mutual_removal_keeps_both_and_reports_a_conflict() throws {
        let aDropsB = try Self.record("A", "B"), bDropsA = try Self.record("B", "A")
        let ab = try Self.signers("A", "B")
        for batch in [[aDropsB, bDropsA], [bDropsA, aDropsB]] {
            let m = merge([], batch, ab)
            XCTAssertEqual(Set(m.kept), [aDropsB, bDropsA]); XCTAssertEqual(m.new.count, 2)
            XCTAssertEqual(Self.pairs(m), [Self.pair(KeyringTests.A, KeyringTests.B)])
        }
        // Once both are known, nothing is reported again.
        let again = merge([aDropsB, bDropsA], [bDropsA, aDropsB], ab)
        XCTAssertTrue(again.conflicts.isEmpty); XCTAssertEqual(again.new, [])
    }

    func test_merge_refuses_every_record_of_a_signer_the_note_removed() throws {
        let aDropsB = try Self.record("A", "B"), bDropsA = try Self.record("B", "A"), bDropsC = try Self.record("B", "C")
        var m = merge([aDropsB], [bDropsA, bDropsC], try Self.signers("A", "B", "C"), noteRemoved: [KeyringTests.B])
        XCTAssertEqual(m.kept, [aDropsB]); XCTAssertEqual(m.new, []); XCTAssertTrue(m.conflicts.isEmpty)
        XCTAssertEqual(m.refused.map(\.raw), [bDropsA, bDropsC])  // device id order: A before C
        // Both incoming: the note refuses B's half of the mutual pair, A's is kept without a conflict.
        m = merge([], [bDropsA, aDropsB], try Self.signers("A", "B"), noteRemoved: [KeyringTests.B])
        XCTAssertEqual(m.new.map(\.raw), [aDropsB]); XCTAssertTrue(m.conflicts.isEmpty)
        XCTAssertEqual(m.refused.map(\.raw), [bDropsA])
    }

    func test_void_by_note_drops_only_known_records_the_rotation_overrode() throws {
        let bDropsA = try Self.record("B", "A"), aDropsB = try Self.record("A", "B"), bDropsC = try Self.record("B", "C")
        let bDropsX = try Self.record("B", "dev-x")  // not in the key file: stays
        let cDropsA = try Self.record("C", "A")  // signer not in the note: stays
        let junk = Array("junk".utf8)
        let known = [bDropsA, aDropsB, bDropsC, bDropsX, cDropsA, junk]
        var r = RemovalRecords.voidByNote(known, groupID: Self.group, noteRemoved: [KeyringTests.B],
                                          members: [KeyringTests.A, KeyringTests.C])
        XCTAssertEqual(r.voided.map(\.raw), [bDropsA, bDropsC])
        XCTAssertEqual(r.kept, [aDropsB, bDropsX, cDropsA, junk])
        // A member the note itself lists is not kept in by the rotation.
        r = RemovalRecords.voidByNote(known, groupID: Self.group, noteRemoved: [KeyringTests.B, KeyringTests.C],
                                      members: [KeyringTests.A, KeyringTests.C])
        XCTAssertEqual(r.voided.map(\.raw), [bDropsA, cDropsA])
        // Another group's record is left to the merge; no note voids nothing.
        let other = try Self.record("B", "A", group: Self.otherGroup)
        r = RemovalRecords.voidByNote([other], groupID: Self.group, noteRemoved: [KeyringTests.B], members: [KeyringTests.A])
        XCTAssertEqual(r.kept, [other]); XCTAssertEqual(r.voided, [])
        r = RemovalRecords.voidByNote(known, groupID: Self.group, noteRemoved: [], members: [KeyringTests.A])
        XCTAssertEqual(r.kept, known); XCTAssertEqual(r.voided, [])
    }

    func test_merge_refuses_backdated_retaliation() throws {
        let aDropsB = try Self.record("A", "B")
        let bDropsA = try Self.record("B", "A", now: 0), bDropsC = try Self.record("B", "C", now: 0)
        let abc = try Self.signers("A", "B", "C")
        let m = merge([aDropsB], [bDropsA, bDropsC], abc)
        XCTAssertEqual(m.kept, [aDropsB, bDropsA]); XCTAssertEqual(m.new.map(\.raw), [bDropsA])
        XCTAssertEqual(Set(m.refused.map(\.deviceID)), [KeyringTests.C])
        XCTAssertEqual(Self.pairs(m), [Self.pair(KeyringTests.A, KeyringTests.B)])
        // All three at once: issued_at decides nothing, C stays, A and B are both out.
        let batch = [bDropsC, bDropsA, aDropsB]
        let orders = [batch, Array(batch.reversed()), Array(batch[1...]) + [batch[0]]]
        let results = Set(orders.map { merge([], $0, abc).kept })
        XCTAssertEqual(results.count, 1)
        XCTAssertEqual(Set(try results.first!.map { try RemovalRecords.parse($0).deviceID }), [KeyringTests.A, KeyringTests.B])
    }

    func test_merge_refuses_a_record_whose_signer_another_new_record_names() throws {
        let aDropsB = try Self.record("A", "B"), bDropsC = try Self.record("B", "C")
        for batch in [[bDropsC, aDropsB], [aDropsB, bDropsC]] {
            let m = merge([], batch, try Self.signers("A", "B"))
            XCTAssertEqual(m.kept, [aDropsB]); XCTAssertEqual(m.refused.map(\.deviceID), [KeyringTests.C])
        }
    }

    func test_merge_record_for_unknown_device_is_kept() throws {
        let raw = try Self.record("A", "lan-only-device-1")
        let m = merge([], [raw], try Self.signers("A"))
        XCTAssertEqual(m.kept, [raw]); XCTAssertEqual(m.new.first?.deviceID, "lan-only-device-1")
    }

    func test_merge_skips_invalid_records_silently() throws {
        let good = try Self.record("A", "C")
        let m = merge([Array("junk".utf8)], [try Self.record("A", "B", group: Self.otherGroup), Array("{}".utf8), good],
                      try Self.signers("A"))
        XCTAssertEqual(m.kept, [good]); XCTAssertEqual(m.new.map(\.raw), [good])
    }

    func test_merge_quota_per_signer_is_reported() throws {
        let raws = try (0..<(RemovalRecords.maxPerSigner + 3)).map { try Self.record("A", String(format: "device-%03d", $0)) }
        let m = merge(Array(raws[..<10]), Array(raws[10...].reversed()), try Self.signers("A"))
        // 64 garbage records by one signer cannot fill the group.
        XCTAssertEqual(m.kept, Array(raws[..<RemovalRecords.maxPerSigner]))
        XCTAssertEqual(m.full.map(\.raw), Array(raws[RemovalRecords.maxPerSigner...]))
        // Another signer still has room.
        let other = merge(m.kept, [try Self.record("B", "device-x")], try Self.signers("A", "B"))
        XCTAssertEqual(other.new.count, 1); XCTAssertEqual(other.full, [])
    }

    func test_merge_total_quota_is_reported() throws {
        // Known records are kept without a signer lookup: 32 signers of 16 records each fill the group.
        var known: [[UInt8]] = []
        for s in 0..<(RemovalRecords.maxRecords / 16) {
            let signer = try DeviceIdentity.generate(random: DetRand("signer-\(s)"))
            for i in 0..<16 {
                known.append(try RemovalRecords.make(identity: signer, kind: "drop", groupID: Self.group,
                                                     deviceID: String(format: "device-%03d", s * 16 + i), epoch: 1,
                                                     issuedAt: Self.t))
            }
        }
        let m = merge(known, [try Self.record("A", "device-x")], try Self.signers("A"))
        XCTAssertEqual(m.kept.count, RemovalRecords.maxRecords); XCTAssertEqual(m.new, []); XCTAssertEqual(m.full.count, 1)
    }

    func test_merge_keeps_known_record_whose_signer_left_the_signers() throws {
        let aDropsC = try Self.record("A", "C"), bDropsA = try Self.record("B", "A")
        let m = merge([aDropsC, bDropsA], [], try Self.signers("B"))
        XCTAssertEqual(m.kept, [aDropsC, bDropsA]); XCTAssertEqual(m.new, [])
    }

    func test_merge_known_records_in_any_order_all_stay() throws {
        let aDropsC = try Self.record("A", "C"), bDropsA = try Self.record("B", "A")
        for known in [[aDropsC, bDropsA], [bDropsA, aDropsC]] {
            XCTAssertEqual(merge(known, [], try Self.signers("A", "B")).kept, known)
        }
    }

    func test_merge_known_records_still_need_shape_and_group() throws {
        let good = try Self.record("A", "C")
        XCTAssertEqual(merge([Array("junk".utf8), try Self.record("A", "B", group: Self.otherGroup), good], [], [:]).kept,
                       [good])
    }

    func test_merge_incoming_checked_against_known_removals() throws {
        let bDropsA = try Self.record("B", "A"), aDropsC = try Self.record("A", "C")
        let m = merge([bDropsA], [aDropsC], try Self.signers("A", "B"))
        XCTAssertEqual(m.kept, [bDropsA]); XCTAssertEqual(m.new, [])
    }

    func test_constants() {
        XCTAssertEqual(RemovalRecords.format, 2)
        XCTAssertEqual(RemovalRecords.label, Array("localgatekeys|sync|removal-record|v2|".utf8))
        XCTAssertEqual(RemovalRecords.suffix, ".lgkrec")
        XCTAssertEqual(RemovalRecords.maxRecords, 512)
        XCTAssertEqual(RemovalRecords.maxPerSigner, 64)
        XCTAssertEqual(RemovalRecords.maxRecordBytes, 4096)
        XCTAssertEqual(RemovalRecords.feature, "removal-v2")
        XCTAssertEqual(RemovalRecords.path(KeyringTests.C), "LocalGateKeys Sync/removed/\(KeyringTests.C).lgkrec")
        XCTAssertNil(RemovalRecords.path("CON"))
    }

    // MARK: shared vectors (removal/records.json)

    func test_record_vectors_constants_and_writer() throws {
        let vec = try Self.vectors()
        let c = vec["constants"] as! [String: Any]
        XCTAssertEqual(c["format"] as? Int, Int(RemovalRecords.format))
        XCTAssertEqual(c["label"] as? String, String(decoding: RemovalRecords.label, as: UTF8.self))
        XCTAssertEqual(c["suffix"] as? String, RemovalRecords.suffix)
        XCTAssertEqual(c["max_record_bytes"] as? Int, RemovalRecords.maxRecordBytes)
        XCTAssertEqual(c["max_records"] as? Int, RemovalRecords.maxRecords)
        XCTAssertEqual(c["max_per_signer"] as? Int, RemovalRecords.maxPerSigner)
        XCTAssertEqual(c["feature"] as? String, RemovalRecords.feature)
        XCTAssertEqual(c["kinds"] as? [String], RemovalRecords.kinds)
        let a = try KeyringTests.identity("A")
        let devices = vec["devices"] as! [String: [String: String]]
        XCTAssertEqual(devices["A"]?["signing_public_b64"], Base64.encode(a.signingPublicKey))
        let writers = vec["writer"] as! [[String: Any]]
        XCTAssertFalse(writers.isEmpty)
        for w in writers {
            let body = w["body"] as! [String: Any]
            let kind = body["kind"] as! String, gid = body["group_id"] as! String, dev = body["device_id"] as! String
            let epoch = Int64(body["epoch"] as! Int), issued = Int64(body["issued_at"] as! Int)
            XCTAssertEqual(body["signer"] as? String, a.deviceID)
            let raw = try RemovalRecords.make(identity: a, kind: kind, groupID: gid, deviceID: dev, epoch: epoch, issuedAt: issued)
            let want = Array((w["record_text"] as! String).utf8)
            // Everything but the (randomized) signature matches byte for byte; the signature verifies.
            func unsigned(_ r: [UInt8]) throws -> [UInt8] { try Self.edited(r) { $0["sig"] = nil } }
            XCTAssertEqual(try unsigned(raw), try unsigned(want), w["name"] as! String)
            XCTAssertEqual(raw.count, want.count)
            let signers = [a.deviceID: a.signingPublicKey]
            XCTAssertEqual(try RemovalRecords.verify(raw, groupID: gid, signers: signers).raw, raw)
            XCTAssertEqual(try RemovalRecords.verify(want, groupID: gid, signers: signers).raw, want)
            let message = RemovalRecords.label + (try CanonicalJSON.encode(.object(RemovalRecords.body(
                kind: kind, groupID: gid, deviceID: dev, epoch: epoch, signer: a.deviceID, issuedAt: issued)), dialect: .utf8))
            XCTAssertEqual(Vectors.hexString(message), w["signed_message_hex"] as? String)
            XCTAssertEqual(try unsigned(want), message.dropFirst(RemovalRecords.label.count).map { $0 })
        }
    }

    func test_record_vectors_verify() throws {
        let vec = try Self.vectors()
        let gid = vec["group_id"] as! String
        var codes = Set<String>()
        for kase in vec["verify"] as! [[String: Any]] {
            let name = kase["name"] as! String
            let signers = (kase["signers"] as! [String: String]).mapValues { Self.b64($0) }
            let raw = Self.b64(kase["record_b64"]), want = kase["expected"] as! [String: Any]
            if want["accept"] as! Bool {
                let rec = try RemovalRecords.verify(raw, groupID: gid, signers: signers)
                let r = want["record"] as! [String: Any]
                XCTAssertEqual(rec.deviceID, r["device_id"] as? String, name)
                XCTAssertEqual(rec.epoch, Int64(r["epoch"] as! Int), name)
                XCTAssertEqual(rec.groupID, r["group_id"] as? String, name)
                XCTAssertEqual(rec.issuedAt, Int64(r["issued_at"] as! Int), name)
                XCTAssertEqual(rec.kind, r["kind"] as? String, name)
                XCTAssertEqual(rec.signer, r["signer"] as? String, name)
                XCTAssertEqual(rec.raw, raw, name)
            } else {
                let c = want["code"] as! String
                XCTAssertEqual(code { try RemovalRecords.verify(raw, groupID: gid, signers: signers) }, c, name)
                codes.insert(c)
            }
        }
        let all = Set((vec["constants"] as! [String: Any])["codes"] as! [String])
        XCTAssertEqual(codes, all.subtracting(["removed-signer"]))
    }

    func test_record_vectors_merge() throws {
        let vec = try Self.vectors()
        let gid = vec["group_id"] as! String
        var names: [String] = []
        for kase in vec["merge"] as! [[String: Any]] {
            let name = kase["name"] as! String
            let signers = (kase["signers"] as! [String: String]).mapValues { Self.b64($0) }
            names.append(name)
            let m = RemovalRecords.merge(known: Self.b64s(kase["known_b64"]), incoming: Self.b64s(kase["incoming_b64"]),
                                         groupID: gid, signers: signers)
            Self.checkMerged(m, kase, name)
        }
        XCTAssertTrue(names.contains("removed-signer"))
        XCTAssertTrue(names.contains("per-signer-quota"))
    }

    /// The fields every `merge` and `note` vector case shares.
    static func checkMerged(_ m: RemovalRecords.Merged, _ kase: [String: Any], _ name: String) {
        XCTAssertEqual(m.kept.map(enc), kase["kept_b64"] as? [String], name)
        XCTAssertEqual(m.new.map { enc($0.raw) }, kase["new_b64"] as? [String], name)
        XCTAssertEqual(m.refused.map { enc($0.raw) }, kase["refused_b64"] as? [String], name)
        XCTAssertEqual(m.full.map { enc($0.raw) }, kase["full_b64"] as? [String], name)
        XCTAssertEqual(m.conflicts.map { [$0.0, $0.1] }, kase["conflicts"] as? [[String]], name)
    }

    /// `note` cases: `voidByNote` (the known records a verified note overrides) and then `merge` with the note's ids.
    func test_record_vectors_note() throws {
        let vec = try Self.vectors()
        let gid = vec["group_id"] as! String
        var names: [String] = []
        for kase in vec["note"] as! [[String: Any]] {
            let name = kase["name"] as! String
            names.append(name)
            let signers = (kase["signers"] as! [String: String]).mapValues { Self.b64($0) }
            let noteRemoved = Set(kase["note_removed"] as! [String]), members = Set(kase["members"] as! [String])
            let (known, voided) = RemovalRecords.voidByNote(Self.b64s(kase["known_b64"]), groupID: gid,
                                                            noteRemoved: noteRemoved, members: members)
            XCTAssertEqual(voided.map { Self.enc($0.raw) }, kase["voided_b64"] as? [String], name)
            let m = RemovalRecords.merge(known: known, incoming: Self.b64s(kase["incoming_b64"]), groupID: gid,
                                         signers: signers, noteRemoved: noteRemoved)
            Self.checkMerged(m, kase, name)
        }
        XCTAssertEqual(names.count, 6)
    }

    /// `note_drop` (round 6, R5-M1): `namesSigner` in either order of the records.
    func test_record_vectors_note_drop() throws {
        let vec = try Self.vectors()
        let gid = vec["group_id"] as! String
        var expected: [Bool] = []
        for kase in vec["note_drop"] as! [[String: Any]] {
            let name = kase["name"] as! String
            let signers = (kase["signers"] as! [String: String]).mapValues { Self.b64($0) }
            let incoming = Self.b64s(kase["incoming_b64"])
            let want = kase["expected"] as! Bool
            expected.append(want)
            for order in [incoming, Array(incoming.reversed())] {
                XCTAssertEqual(RemovalRecords.namesSigner(order, groupID: gid, signers: signers,
                                                          noteSigner: kase["note_signer"] as! String), want, name)
            }
        }
        XCTAssertEqual(expected.sorted { !$0 && $1 }, [false, false, true, true])
    }

    // MARK: keyring drop

    func test_drop_members_same_epoch_mac_verifies() throws {
        let ring = try KeyringTests.ring("keyring_epoch1.json"), gk = try KeyringTests.epochKey("1")
        let dropped = try Keyring.dropMembers(ring, trusted: gk, identity: try KeyringTests.identity("A"), remove: [KeyringTests.C])
        XCTAssertEqual(try Keyring.accept(dropped, trusted: gk, identity: try KeyringTests.identity("B")), gk)
        let d = KeyringTests.obj(dropped), r = KeyringTests.obj(ring)
        XCTAssertEqual(d["epoch"], .int(1)); XCTAssertEqual(r["epoch"], .int(1))
        XCTAssertEqual(FolderSync.memberIDs(dropped), [KeyringTests.A, KeyringTests.B])
        XCTAssertEqual(Set(KeyringTests.obj(d["device_wraps"]).keys), [KeyringTests.A, KeyringTests.B])
        XCTAssertEqual(d["prev_mac"], r["prev_mac"]); XCTAssertNotEqual(d["mac"], r["mac"])
        let rest: (([String: JSONValue]) -> [String: JSONValue]) = { o in
            o.filter { !["members", "device_wraps", "mac"].contains($0.key) }
        }
        XCTAssertEqual(rest(d), rest(r))
        // The removed device opens nothing new: its old wrap is gone.
        XCTAssertEqual(code { try Keyring.unwrapDevice(dropped, identity: try KeyringTests.identity("C")) }, "not-member")
    }

    func test_drop_members_refuses_self() throws {
        XCTAssertEqual(code { try Keyring.dropMembers(try KeyringTests.ring("keyring_epoch1.json"), trusted: try KeyringTests.epochKey("1"),
                                                      identity: try KeyringTests.identity("A"), remove: [KeyringTests.A]) },
                       "cannot-remove-self")
    }

    func test_drop_members_refuses_non_member() throws {
        XCTAssertEqual(code { try Keyring.dropMembers(try KeyringTests.ring("keyring_epoch1.json"), trusted: try KeyringTests.epochKey("1"),
                                                      identity: try KeyringTests.identity("A"),
                                                      remove: ["d4444444-0000-4000-8000-00000000000d"]) }, "not-member")
    }

    func test_drop_members_refuses_stale_trust_and_tampering() throws {
        let ring = try KeyringTests.ring("keyring_epoch1.json"), gk = try KeyringTests.epochKey("1")
        let a = try KeyringTests.identity("A")
        XCTAssertEqual(code { try Keyring.dropMembers(ring, trusted: try GroupKey(groupID: gk.groupID, epoch: 2, key: gk.key),
                                                      identity: a, remove: [KeyringTests.C]) }, "stale-trust")
        XCTAssertEqual(code { try Keyring.dropMembers(ring, trusted: try GroupKey(groupID: gk.groupID, epoch: 1, key: [UInt8](repeating: 0, count: 32)),
                                                      identity: a, remove: [KeyringTests.C]) }, "tampered")
    }

    func test_drop_members_refuses_a_share_group() throws {
        let a = try DeviceIdentity.generate(random: DetRand("share-a"))
        let spec = ShareKeyring.Spec(collectionID: "0b9a6c1e-2f3d-4a5b-8c7d-9e0f1a2b3c4d", name: "Family", sharedMode: "edit")
        let (ring, gk) = try ShareKeyring.create(password: "correct horse battery staple 7!", identity: a, name: "A", spec: spec,
                                                 random: DetRand("share"), now: FixedClock(now: Self.t),
                                                 derive: GroupCreateTests.cheapKDF)
        XCTAssertEqual(code { try Keyring.dropMembers(ring, trusted: gk, identity: a, remove: [KeyringTests.B]) }, "share-group")
    }

    /// `keyring_drop.json`: the output is byte for byte the desktop's (wraps are kept, only the MAC is recomputed).
    func test_keyring_drop_vector() throws {
        let vec = try Vectors.json("keyring_drop.json")
        let ring = try KeyringTests.ring(vec["input"] as! String), gk = try KeyringTests.epochKey("1")
        XCTAssertEqual(Vectors.hexString(gk.key), vec["group_key_hex"] as? String)
        let me = try KeyringTests.identity(vec["device"] as! String)
        let dropped = try Keyring.dropMembers(ring, trusted: gk, identity: me, remove: vec["remove"] as! [String])
        let text = vec["output_text"] as! String
        XCTAssertEqual(String(decoding: try CanonicalJSON.encode(dropped, dialect: .utf8), as: UTF8.self), text)
        XCTAssertEqual(try Keyring.accept(try Keyring.parse(Array(text.utf8)), trusted: gk, identity: try KeyringTests.identity("B")), gk)
        for refusal in vec["refusals"] as! [[String: Any]] {
            let trusted = try GroupKey(groupID: gk.groupID, epoch: Int64(refusal["trusted_epoch"] as! Int),
                                       key: Vectors.hex(refusal["trusted_key_hex"] as! String))
            XCTAssertEqual(code { try Keyring.dropMembers(ring, trusted: trusted, identity: me, remove: refusal["remove"] as! [String]) },
                           refusal["reason"] as? String)
        }
    }
}
