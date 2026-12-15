import XCTest
import Foundation
@testable import LGKCore

// Custom item icons (contract docs/superpowers/specs/2026-11-30-custom-item-icons.md) against the desktop's bytes in
// `tests/vectors/item_icons/` (scripts/make_item_icon_vectors.py): the icon states (I1), the picture header checks
// (I1/I5), the reserved ids, the signed `.lgkicon` capability file and the `features` message (I4).

private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func a(_ v: JSONValue?) -> [JSONValue] { if case .array(let x)? = v { return x }; return [] }
private func s(_ v: JSONValue?) -> String { if case .string(let x)? = v { return x }; return "" }
private func i(_ v: JSONValue?) -> Int64 { if case .int(let x)? = v { return x }; return -1 }
private func canonical(_ v: JSONValue) throws -> [UInt8] { try CanonicalJSON.encode(v, dialect: .utf8) }
private func loadVector(_ name: String) throws -> [String: JSONValue] {
    o(try CanonicalJSON.parse(Array(try Data(contentsOf: Vectors.shared("item_icons/\(name)")))))
}

final class IconVectorTests: XCTestCase {
    static let peer = "a1111111-0000-4000-8000-00000000000a"

    func reason(_ f: () throws -> Any?) -> String? {
        do { _ = try f(); return nil } catch let e as RecordError { return e.reason } catch let e as LanSyncError {
            return e.reason
        } catch {
            return "other: \(error)"
        }
    }

    func state(_ id: String, _ wrapper: JSONValue?) throws -> ItemState {
        try ItemState(itemID: id, vv: [Self.peer: 1], deleted: false, deletedAt: nil, item: wrapper)
    }

    // MARK: states.json

    func test_valid_icon_states_are_accepted_and_rebuilt_byte_for_byte() throws {
        let doc = try loadVector("states.json")
        XCTAssertEqual(s(doc["ns"]), IconStates.namespace)
        XCTAssertEqual(s(doc["prefix"]), IconStates.prefix)
        XCTAssertEqual(i(doc["schema"]), Wrapper.schema)
        XCTAssertEqual(i(doc["max_picture_icons"]), Int64(IconStates.maxPictures))
        XCTAssertEqual(Set(a(doc["glyphs"]).map { s($0) }), Set(IconStates.glyphs))
        XCTAssertEqual(IconStates.glyphs.count, 14)
        let valid = a(doc["valid"]).map { o($0) }
        XCTAssertEqual(valid.count, 9)
        for v in valid {
            let name = s(v["name"]), sid = s(v["id"])
            let wrapper = try XCTUnwrap(v["wrapper"])
            let st = try state(sid, wrapper)
            let record = try IconStates.unwrap(st, isCopy: false)
            XCTAssertEqual(try SyncMeta.digest(wrapper), s(v["digest"]), name)
            let choice = try XCTUnwrap(IconStates.choice(record), name)
            let rebuilt = IconStates.wrapper(IconStates.record(itemID: s(record["item_id"]), choice: choice,
                                                               updatedAt: i(record["updated_at"])))
            XCTAssertEqual(try canonical(rebuilt), try canonical(wrapper), name)
            XCTAssertEqual(IconStates.stateID(.object(record)), sid, name)
            // The run's check accepts it with icons; without, it is refused like any record under a reserved id.
            XCTAssertNil(SyncRunner.check(st, licenseKeys: [:], icons: true), name)
            XCTAssertEqual(SyncRunner.check(st, licenseKeys: [:]), "bad-remote", name)
        }
    }

    func test_malformed_icon_states_give_the_desktop_reason() throws {
        let doc = try loadVector("states.json")
        let malformed = a(doc["malformed"]).map { o($0) }
        XCTAssertEqual(malformed.count, 45)
        for m in malformed {
            let name = s(m["name"])
            let st = try state(s(m["id"]), m["wrapper"])
            XCTAssertEqual(reason { try IconStates.unwrap(st, isCopy: false) }, s(m["reason"]), name)
            // The run's check gives the same verdict, so the state is quarantined alone.
            XCTAssertEqual(SyncRunner.check(st, licenseKeys: [:], icons: true), s(m["reason"]), name)
        }
    }

    func test_ids_and_the_tombstone_shape() throws {
        let doc = try loadVector("states.json")
        let ids = a(doc["ids"]).map { o($0) }
        XCTAssertEqual(ids.count, 11)
        for entry in ids {
            let id = s(entry["id"])
            XCTAssertEqual(IconStates.isStateID(id), entry["icon_state_id"] == .bool(true), id)
            let reserved = CollectionStates.isReserved(id, nil) || Wrapper.isHeirID(id) || Wrapper.isLicenseID(id)
            XCTAssertEqual(reserved, entry["reserved"] == .bool(true), id)
        }
        // Clearing an icon travels as a plain tombstone: deleted, no item.
        let tomb = o(doc["tombstone"])
        XCTAssertEqual(tomb["deleted"], .bool(true))
        XCTAssertEqual(tomb["item"], .null)
        XCTAssertTrue(IconStates.isStateID(s(tomb["id"])))
    }

    func test_a_conflict_copy_of_an_icon_state_is_dropped_without_a_word() throws {
        let doc = try loadVector("states.json")
        let copy = o(doc["conflict_copy"])
        XCTAssertEqual(s(copy["expected"]), "dropped")
        let copyID = s(copy["id"])
        let st = try state(copyID, copy["wrapper"])
        XCTAssertNoThrow(try IconStates.unwrap(st, isCopy: true))
        XCTAssertNil(SyncRunner.check(st, licenseKeys: [:], icons: true))
        // A store holding the item: the copy reaches the apply and is dropped, no issue, nothing written.
        let item = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
        let snap = StoreSnapshot(records: [item: CollectionCatalogTests.item(item)])
        for icons in [true, false] {
            let report = SyncRunner.run(store: snap, views: [PeerView(deviceID: Self.peer, states: [st])], device: "dev-a",
                                        now: 1_800_000_000, icons: icons)
            XCTAssertEqual(report.issues, [], "icons \(icons)")
            XCTAssertNil(report.records?[copyID], "icons \(icons)")
            XCTAssertEqual((report.records ?? snap.records).keys.filter { $0 != item }, [], "icons \(icons)")
        }
    }

    // MARK: picture.json

    func test_picture_header_checks_match_the_desktop() throws {
        let doc = try loadVector("picture.json")
        XCTAssertEqual(i(doc["max_bytes"]), Int64(IconStates.maxPNGBytes))
        XCTAssertEqual(i(doc["max_side"]), Int64(IconStates.maxSide))
        let cases = a(doc["cases"]).map { o($0) }
        XCTAssertEqual(cases.count, 17)
        for c in cases {
            let name = s(c["name"])
            let bytes = try Base64.decodeStrict(s(c["b64"]))
            XCTAssertEqual(Int64(bytes.count), i(c["bytes"]), name)
            XCTAssertEqual(IconStates.pngBytesOK(bytes), c["accept"] == .bool(true), name)
            // Through the record text as well: canonical base64 of the same bytes.
            XCTAssertEqual(IconStates.pngBytes(Base64.encode(bytes)) != nil, c["accept"] == .bool(true), name)
        }
    }

    // MARK: capability.json

    func test_lgkicon_capability_and_features_message() throws {
        let doc = try loadVector("capability.json")
        XCTAssertEqual(s(doc["feature"]), LanFeatures.icons)
        let gk = try GroupKey(groupID: s(doc["group_id"]), epoch: i(doc["epoch"]), key: Vectors.hex(s(doc["group_key_hex"])))
        let deviceA = try KeyringTests.identity(s(doc["device"])), deviceB = try KeyringTests.identity("B")
        let signer = Base64.encode(deviceA.signingPublicKey)
        XCTAssertEqual(signer, s(doc["signer_b64"]))
        func file(_ name: String) throws -> (raw: [UInt8], sig: [UInt8]) {
            (try Base64.decodeStrict(s(o(doc[name])["file_b64"])), try Base64.decodeStrict(s(o(doc[name])["sig_b64"])))
        }
        let icon = try file("lgkicon"), copied = try file("lgkcol_copied_as_lgkicon")
        XCTAssertEqual(i(o(doc["lgkicon"])["counter"]), FeatureCapability.Feature.icons.counter)
        XCTAssertEqual(FeatureCapability.Feature.icons.suffix, s(o(doc["suffixes"])["icons"]))
        XCTAssertEqual(FeatureCapability.Feature.icons.signatureSuffix, s(o(doc["suffixes"])["icons_sig"]))
        XCTAssertTrue(FeatureCapability.verify(icon.raw, sig: icon.sig, key: gk, deviceID: deviceA.deviceID, signer: signer,
                                               feature: .icons))
        // The `.lgkcol` file placed under the `.lgkicon` names never counts; nor another signer or another device.
        XCTAssertEqual(o(doc["lgkcol_copied_as_lgkicon"])["capable"], .bool(false))
        XCTAssertFalse(FeatureCapability.verify(copied.raw, sig: copied.sig, key: gk, deviceID: deviceA.deviceID,
                                                signer: signer, feature: .icons))
        XCTAssertFalse(FeatureCapability.verify(icon.raw, sig: icon.sig, key: gk, deviceID: deviceA.deviceID,
                                                signer: signer, feature: .collections))
        XCTAssertFalse(FeatureCapability.verify(icon.raw, sig: icon.sig, key: gk, deviceID: deviceA.deviceID,
                                                signer: Base64.encode(deviceB.signingPublicKey), feature: .icons))
        XCTAssertFalse(FeatureCapability.verify(icon.raw, sig: icon.sig, key: gk, deviceID: deviceB.deviceID,
                                                signer: signer, feature: .icons))
        let mine = try FeatureCapability.encode(key: gk, identity: deviceA, feature: .icons,
                                                clock: FixedClock(now: i(doc["written_at"])), random: DetRand("icon-cap"))
        XCTAssertTrue(FeatureCapability.verify(mine.file, sig: mine.sig, key: gk, deviceID: deviceA.deviceID, signer: signer,
                                               feature: .icons))

        // The folder's check: `.lgkicon` counts, the `.lgkcol` file copied under its names does not.
        let folder = MemoryFolder()
        let paths = try XCTUnwrap(FolderBlobs.capPaths(deviceA.deviceID, feature: .icons))
        XCTAssertTrue(paths.cap.hasSuffix(deviceA.deviceID + ".lgkicon"))
        XCTAssertTrue(paths.sig.hasSuffix(deviceA.deviceID + ".lgkicon.lgksig"))
        folder.files[paths.cap] = icon.raw
        folder.files[paths.sig] = icon.sig
        XCTAssertTrue(FolderBlobs(access: folder).capable(gk, deviceID: deviceA.deviceID, signer: signer, feature: .icons))
        folder.files[paths.cap] = copied.raw
        folder.files[paths.sig] = copied.sig
        XCTAssertFalse(FolderBlobs(access: folder).capable(gk, deviceID: deviceA.deviceID, signer: signer, feature: .icons))

        XCTAssertEqual(a(doc["features"]).map { s($0) }, LanFeatures.ours)
        XCTAssertEqual(try LanFeatures.encode(LanFeatures.ours), Array(s(doc["features_message"]).utf8))
        XCTAssertEqual(try LanMessages.encode(.features(LanFeatures.ours)), Array(s(doc["features_message"]).utf8))
        let messages = a(doc["messages"]).map { o($0) }
        XCTAssertEqual(messages.count, 8)
        for m in messages {
            let name = s(m["name"]), raw = Array(s(m["raw"]).utf8)
            XCTAssertEqual(reason { try LanFeatures.parse(raw) } ?? "ok", s(m["verdict"]), name)
            XCTAssertEqual(reason { try LanMessages.parse(raw) } ?? "ok", s(m["verdict"]), name)
            let listed = (try? LanFeatures.parse(raw)).map(LanFeatures.readsIcons) ?? false
            XCTAssertEqual(listed, m["icon_peer"] == .bool(true), name)
        }
    }
}
