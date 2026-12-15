import XCTest
import Foundation
import Crypto
@testable import LGKCore

/// Rotation note (`removed/epoch-<N>.lgkrot`, desktop `sync/rotation_note.py`): the removed ids a rotation to epoch N
/// was made against, MACed under G(N) and signed by the rotating device (format 2, security re-review R4-I1). Mirrors
/// `tests/test_rotation_note.py` and the rotation note part of `tests/test_sync_vectors.py`. CryptoKit's Ed25519
/// signatures are randomized, so a note made here is compared with the vector without its `sig`, and the `sig` is
/// verified instead.
final class RotationNoteTests: XCTestCase {
    static let gk = try! GroupKey(groupID: RemovalRecordsTests.group, epoch: 3, key: Array(0..<32))
    static let me = try! DeviceIdentity.generate(deviceID: "me", random: DetRand("note-me"))
    static let other = try! DeviceIdentity.generate(deviceID: "other", random: DetRand("note-other"))

    func code(_ f: () throws -> Any) -> String? {
        do { _ = try f(); return nil } catch let e as RotationNoteError { return e.code } catch { return "other: \(error)" }
    }

    static func obj(_ raw: [UInt8]) throws -> [String: JSONValue] { KeyringTests.obj(try CanonicalJSON.parse(raw)) }
    static func encode(_ o: [String: JSONValue]) throws -> [UInt8] { try CanonicalJSON.encode(.object(o), dialect: .utf8) }
    static func strings(_ a: [String]) -> JSONValue { .array(a.map { .string($0) }) }

    /// `o` with a valid MAC under `gk` (what any holder of G(N) can do), its signature left as is.
    static func remac(_ o: [String: JSONValue], _ gk: GroupKey = gk) throws -> [UInt8] {
        var body = o
        body["mac"] = nil
        body["sig"] = nil
        var out = o
        out["mac"] = .string(Base64.encode(try RotationNote.mac(gk, body)))
        return try encode(out)
    }

    func test_round_trip_sorts_and_dedupes() throws {
        let raw = try RotationNote.make(Self.gk, removed: ["dev-b", "dev-a", "dev-b"], signer: Self.me)
        let o = try Self.obj(raw)
        XCTAssertEqual(o["format"], .int(2)); XCTAssertEqual(RotationNote.format, 2)
        XCTAssertEqual(o["group_id"], .string(RemovalRecordsTests.group)); XCTAssertEqual(o["epoch"], .int(3))
        XCTAssertEqual(o["removed"], Self.strings(["dev-a", "dev-b"])); XCTAssertEqual(o["signer"], .string("me"))
        XCTAssertEqual(try Self.encode(o), raw)
        let note = try RotationNote.verify(raw, Self.gk)
        XCTAssertEqual(note.removed, ["dev-a", "dev-b"]); XCTAssertEqual(note.epoch, 3); XCTAssertEqual(note.raw, raw)
        XCTAssertEqual(note.signer, "me")
    }

    func test_empty_removed_is_valid() throws {
        XCTAssertEqual(try RotationNote.verify(try RotationNote.make(Self.gk, removed: [], signer: Self.me), Self.gk).removed, [])
    }

    func test_name_and_labels() {
        XCTAssertEqual(RotationNote.name(12), "epoch-12.lgkrot")
        XCTAssertEqual(RotationNote.path(12), "LocalGateKeys Sync/removed/epoch-12.lgkrot")
        XCTAssertEqual(RotationNote.info, Array("localgatekeys|sync|rotation-note|v1|".utf8))  // MAC key: unchanged
        XCTAssertEqual(RotationNote.signLabel, Array("localgatekeys|sync|rotation-note|v2|".utf8))
    }

    func test_signature_is_checked_against_the_signers_key() throws {
        let note = try RotationNote.verify(try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.me), Self.gk)
        XCTAssertTrue(note.signedBy(Self.me.signingPublicKey))
        XCTAssertFalse(note.signedBy(Self.other.signingPublicKey))
        XCTAssertFalse(note.signedBy(Array("short".utf8)))
        // OTHER signs a note claiming ME as its signer: the MAC is valid (any holder of G(N)), the signature is not.
        var o = try Self.obj(try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.other))
        o["signer"] = .string("me")
        let forged = try RotationNote.verify(try Self.remac(o), Self.gk)
        XCTAssertEqual(forged.signer, "me"); XCTAssertFalse(forged.signedBy(Self.me.signingPublicKey))
    }

    func test_signature_covers_the_label_and_the_body() throws {
        let o = try Self.obj(try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.me))
        var body = o
        body["mac"] = nil
        body["sig"] = nil
        let sig = try Base64.decodeStrict(KeyringTests.str(o["sig"]))
        XCTAssertTrue(DeviceIdentity.verify(signature: sig, message: RotationNote.signLabel + (try Self.encode(body)),
                                            publicKey: Self.me.signingPublicKey))
    }

    func test_a_note_never_lists_its_signer() throws {
        XCTAssertEqual(code { try RotationNote.make(Self.gk, removed: ["dev-a", "me"], signer: Self.me) }, "malformed")
        var o = try Self.obj(try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.me))
        o["removed"] = Self.strings(["dev-a", "me"])
        XCTAssertEqual(code { try RotationNote.verify(try Self.remac(o), Self.gk) }, "malformed")
    }

    func test_wrong_key_epoch_or_group() throws {
        let raw = try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.me)
        let cases: [(GroupKey, String)] = [
            (try GroupKey(groupID: Self.gk.groupID, epoch: 3, key: [UInt8](repeating: 0, count: 32)), "bad-mac"),
            (try GroupKey(groupID: Self.gk.groupID, epoch: 4, key: Self.gk.key), "wrong-epoch"),
            (try GroupKey(groupID: RemovalRecordsTests.otherGroup, epoch: 3, key: Self.gk.key), "wrong-group"),
        ]
        for (other, want) in cases { XCTAssertEqual(code { try RotationNote.verify(raw, other) }, want) }
    }

    func test_malformed_or_tampered_is_refused() throws {
        func make(_ removed: [String]) throws -> [UInt8] { try RotationNote.make(Self.gk, removed: removed, signer: Self.me) }
        func tamper(_ raw: [UInt8], _ key: String, _ value: JSONValue?) throws -> [UInt8] {
            var o = try Self.obj(raw)
            o[key] = value
            return try Self.encode(o)
        }
        /// A structural change with a valid MAC again, so the parser (not the MAC) must refuse it.
        func remacked(_ raw: [UInt8], _ key: String, _ value: JSONValue?) throws -> [UInt8] {
            var o = try Self.obj(raw)
            o[key] = value
            return try Self.remac(o)
        }
        let a = try make(["dev-a"])
        let text = String(decoding: a, as: UTF8.self)
        let bads: [(raw: [UInt8], code: String)] = [
            ([], "malformed"), (Array("[]".utf8), "malformed"), (Array("{}".utf8), "malformed"),
            (Array("not json".utf8), "malformed"),
            (try tamper(a, "removed", Self.strings(["dev-b"])), "bad-mac"),  // MAC no longer matches
            (try tamper(a, "extra", .int(1)), "malformed"),
            (try remacked(try make(["dev-b", "dev-a"]), "removed", Self.strings(["dev-b", "dev-a"])), "malformed"),  // not sorted
            (try remacked(a, "removed", Self.strings(["dev-a", "dev-a"])), "malformed"),
            (try remacked(a, "removed", Self.strings(["bad id!"])), "malformed"),
            (try tamper(a, "format", .int(1)), "malformed"),
            (try tamper(a, "mac", .string("AAAA")), "malformed"),
            (try tamper(a, "sig", .string("AAAA")), "malformed"),
            (try tamper(a, "signer", .string("bad id!")), "malformed"),
            (try tamper(a, "sig", nil), "malformed"),
            (try tamper(a, "signer", nil), "malformed"),
            (Array(text.replacingOccurrences(of: ",", with: ", ", options: [], range: text.range(of: ",")).utf8), "malformed"),
        ]
        for (i, bad) in bads.enumerated() {
            XCTAssertEqual(code { try RotationNote.verify(bad.raw, Self.gk) }, bad.code, "case \(i)")
        }
        // The re-MACed structural cases differ from the original only where changed: the MAC itself is valid.
        XCTAssertEqual(code { try RotationNote.verify(try remacked(a, "removed", Self.strings(["dev-a"])), Self.gk) }, nil)
    }

    func test_bounds() throws {
        let ids = (0..<RotationNote.maxRemoved).map { String(format: "d%04d", $0) }
        XCTAssertEqual(try RotationNote.verify(try RotationNote.make(Self.gk, removed: ids, signer: Self.me), Self.gk)
            .removed.count, RotationNote.maxRemoved)
        XCTAssertEqual(code { try RotationNote.make(Self.gk, removed: ids + ["one-more"], signer: Self.me) }, "too-many")
        XCTAssertEqual(RotationNote.maxRemoved, 1024)
        // 1024 ids of 128 characters, a 128-character signer and group id, the largest epoch: still within the bound.
        let longest = (0..<RotationNote.maxRemoved).map { String(repeating: "x", count: 124) + String(format: "%04d", $0) }
        let longSigner = try DeviceIdentity(deviceID: String(repeating: "y", count: 128),
                                            signingPrivate: Self.me.signingPrivateKey,
                                            exchangePrivate: Self.me.exchangePrivateKey)
        let big = try GroupKey(groupID: String(repeating: "g", count: 128), epoch: 9_007_199_254_740_991, key: Self.gk.key)
        XCTAssertLessThanOrEqual(try RotationNote.make(big, removed: longest, signer: longSigner).count, RotationNote.maxBytes)
        XCTAssertEqual(RotationNote.maxBytes, 136 * 1024)  // unchanged by the signature
        XCTAssertEqual(LanMessages.maxNoteChars, 185_688)  // the Wi-Fi `key-update` note limit stays
        let padded = [0x7B] + [UInt8](repeating: 0x20, count: RotationNote.maxBytes) + [0x7D]
        XCTAssertEqual(code { try RotationNote.verify(padded, Self.gk) }, "malformed")
    }

    func test_mac_is_hkdf_of_the_epoch_key() throws {
        let o = try Self.obj(try RotationNote.make(Self.gk, removed: ["dev-a"], signer: Self.me))
        var body = o
        body["mac"] = nil
        body["sig"] = nil
        let key = CryptoBox.hkdf(ikm: Self.gk.key, salt: Array(RemovalRecordsTests.group.utf8),
                                 info: RotationNote.info + Array("3".utf8), length: 32)
        let want = Array(HMAC<SHA256>.authenticationCode(for: try Self.encode(body), using: SymmetricKey(data: key)))
        XCTAssertEqual(try Base64.decodeStrict(KeyringTests.str(o["mac"])), want)
    }

    // MARK: shared vectors (removal/rotation_notes.json)

    func test_rotation_note_vectors() throws {
        let vec = try Vectors.json("removal/rotation_notes.json")
        let c = vec["constants"] as! [String: Any]
        XCTAssertEqual(c["format"] as? Int, Int(RotationNote.format))
        XCTAssertEqual(c["label"] as? String, String(decoding: RotationNote.info, as: UTF8.self))
        XCTAssertEqual(c["sign_label"] as? String, String(decoding: RotationNote.signLabel, as: UTF8.self))
        XCTAssertEqual(c["suffix"] as? String, RotationNote.suffix)
        XCTAssertEqual(c["file_name_epoch_2"] as? String, RotationNote.name(2))
        XCTAssertEqual(c["max_removed"] as? Int, RotationNote.maxRemoved)
        XCTAssertEqual(c["max_note_bytes"] as? Int, RotationNote.maxBytes)
        let gk = try GroupKey(groupID: vec["group_id"] as! String, epoch: Int64(vec["epoch"] as! Int),
                              key: Vectors.hex(vec["key_hex"] as! String))
        XCTAssertEqual(gk.key, try KeyringTests.epochKey("2").key)
        let makes = vec["make"] as! [[String: Any]]
        XCTAssertFalse(makes.isEmpty)
        for kase in makes {
            let name = kase["name"] as! String
            let signer = try KeyringTests.identity(kase["signer"] as! String)
            let raw = try RotationNote.make(gk, removed: kase["removed_input"] as! [String], signer: signer)
            let want = Array((kase["note_text"] as! String).utf8)
            // Everything but the (randomized) signature matches byte for byte; both signatures verify.
            func unsigned(_ r: [UInt8]) throws -> [UInt8] {
                var o = try Self.obj(r)
                o["sig"] = nil
                return try Self.encode(o)
            }
            XCTAssertEqual(try unsigned(raw), try unsigned(want), name)
            XCTAssertEqual(raw.count, want.count, name)
            let key = CryptoBox.hkdf(ikm: gk.key, salt: Array(gk.groupID.utf8), info: RotationNote.info + Array("2".utf8),
                                     length: 32)
            XCTAssertEqual(Vectors.hexString(key), kase["mac_key_hex"] as? String, name)
            let body = Array((kase["body_text"] as! String).utf8)
            let mac = Array(HMAC<SHA256>.authenticationCode(for: body, using: SymmetricKey(data: key)))
            XCTAssertEqual(KeyringTests.str(try Self.obj(want)["mac"]), Base64.encode(mac), name)
            for r in [raw, want] {
                let sig = try Base64.decodeStrict(KeyringTests.str(try Self.obj(r)["sig"]))
                XCTAssertTrue(DeviceIdentity.verify(signature: sig, message: RotationNote.signLabel + body,
                                                    publicKey: signer.signingPublicKey), name)
                XCTAssertTrue(try RotationNote.verify(r, gk).signedBy(signer.signingPublicKey), name)
            }
        }
        var codes = Set<String>()
        var notes: [String: [UInt8]] = [:]
        for kase in vec["verify"] as! [[String: Any]] {
            let name = kase["name"] as! String
            let raw = Array(Data(base64Encoded: kase["note_b64"] as! String)!)
            notes[name] = raw
            let want = kase["expected"] as! [String: Any]
            if want["accept"] as! Bool {
                let note = try RotationNote.verify(raw, gk)
                XCTAssertEqual(note.removed, want["removed"] as? [String], name)
                XCTAssertEqual(note.signer, want["signer"] as? String, name)
            } else {
                let c = want["code"] as! String
                XCTAssertEqual(code { try RotationNote.verify(raw, gk) }, c, name)
                codes.insert(c)
            }
        }
        XCTAssertEqual(codes, Set(c["codes"] as! [String]))
        var signed: [Bool] = []
        for kase in vec["signed_by"] as! [[String: Any]] {
            let note = try RotationNote.verify(notes[kase["note_case"] as! String]!, gk)
            let key = try KeyringTests.identity(kase["key_of"] as! String).signingPublicKey
            XCTAssertEqual(note.signedBy(key), kase["expected"] as? Bool, kase["name"] as? String ?? "")
            signed.append(note.signedBy(key))
        }
        XCTAssertEqual(signed, [true, false, false])
        for kase in vec["make_refusals"] as! [[String: Any]] {
            let count = kase["removed_count"] as! Int
            let removed = count == 1 ? [kase["removed_first"] as! String]
                : (0..<count).map { String(format: "device-%04d", $0) }
            XCTAssertEqual(code { try RotationNote.make(gk, removed: removed, signer: try KeyringTests.identity("A")) },
                           kase["code"] as? String, kase["name"] as? String ?? "")
        }
    }
}
