import XCTest
import Foundation
import Crypto
@testable import LGKCore

private func obj(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let o)? = v { return o }; return [:] }
private func arr(_ v: JSONValue?) -> [JSONValue] { if case .array(let a)? = v { return a }; return [] }
private func str(_ v: JSONValue?) -> String { if case .string(let s)? = v { return s }; return "" }
private func vec(_ name: String) throws -> [String: JSONValue] { obj(try CanonicalJSON.parse(Array(Vectors.data(name)))) }

/// Removal v2 over Wi-Fi (`LanRemoval`, desktop `lan_sync_removal`; LAN_SYNC_V3.md section 7): the `removals`
/// exchange, the key handover (`key-update` / `key-ok`), `seen_epoch` and the plain removal of Wi-Fi peers. Mirrors
/// `tests/test_lan_removal_v2.py` at the responder and state level (the desktop's loopback harness has no Swift
/// counterpart; the initiator orchestration is the app's) and the `removal_v2` part of `lan/messages.json`.
final class LanRemovalV2Tests: XCTestCase {
    static let groupID = LanTests.groupID
    static let install = "mac-install-0001"
    let t0: Int64 = 1_790_000_900

    func identity(_ who: String) throws -> DeviceIdentity { try KeyringTests.identity(who) }
    func id(_ who: String) throws -> String { try identity(who).deviceID }

    func lanPeer(_ who: String, revoked: Bool = false) throws -> LanPeer {
        let i = try identity(who)
        return LanPeer(deviceID: i.deviceID, groupID: Self.groupID, name: who, signingPublic: i.signingPublicKey,
                       exchangePublic: i.exchangePublicKey, pairedAt: 1, revoked: revoked)
    }

    /// `who`'s vault (empty) in the vectors' group at `epoch` (key of `expected.json`), listing `peers`.
    func store(_ who: String, peers: [String], epoch: Int64 = 1, keyring: [UInt8]? = nil) throws -> MemoryStore {
        let gk = try KeyringTests.epochKey("\(epoch)")
        var state = SyncGroupState(groupID: gk.groupID, epoch: epoch, key: gk.key, identity: try identity(who),
                                   installID: Self.install, hasFolder: false, ownCounter: 4,
                                   lanPeers: try peers.map { try lanPeer($0) })
        if let keyring {
            state.keyring = keyring
            state.membersEpoch = epoch
            state.members = FolderSync.memberIDs(try Keyring.parse(keyring)).sorted()
        }
        return MemoryStore(StoreSnapshot(sync: state))
    }

    func responder(_ store: MemoryStore, licenceOnly: Bool = false, collections: Bool = true) -> LanResponder {
        LanResponder(store: store, installID: Self.install,
                     counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: 0)),
                     random: SystemRandomSource(), clock: FixedClock(now: t0), licenceOnly: { licenceOnly },
                     collections: collections)
    }

    func ask(_ r: LanResponder, _ who: String, _ message: LanMessage) throws -> LanMessage {
        try LanMessages.parse(r.serve(peer: try lanPeer(who), request: try LanMessages.encode(message)))
    }

    func record(_ signer: String, _ device: String, kind: String = "drop", epoch: Int64 = 1) throws -> String {
        let deviceID = (try? id(device)) ?? device
        return Base64.encode(try RemovalRecords.make(identity: try identity(signer), kind: kind, groupID: Self.groupID,
                                                     deviceID: deviceID, epoch: epoch, issuedAt: t0))
    }

    /// A rotation note of `epoch` and `key` naming `removed`, signed by `signer` (default A, the sender in these tests).
    func note(epoch: Int64, key: [UInt8], removed: [String] = [], signer: DeviceIdentity? = nil) throws -> [UInt8] {
        try RotationNote.make(try GroupKey(groupID: Self.groupID, epoch: epoch, key: key), removed: removed,
                              signer: try signer ?? identity("A"))
    }

    /// A `key-update` (desktop `_key_update`): `note` defaults to a valid rotation note of `epoch` and `key` naming
    /// `removed`, signed by `signer` (default A).
    func keyUpdate(epoch: Int64, key: [UInt8], keyring: [UInt8]? = nil, records: [String] = [], note: [UInt8]? = nil,
                   removed: [String] = [], signer: DeviceIdentity? = nil) throws -> LanMessage {
        let raw = try note ?? self.note(epoch: epoch, key: key, removed: removed, signer: signer)
        return .keyUpdate(groupID: Self.groupID, epoch: epoch, key: Base64.encode(key),
                          keyring: keyring.map { Base64.encode($0) }, records: records, note: Base64.encode(raw))
    }

    func randomKey(_ label: String) -> [UInt8] { Array(SHA256.hash(data: Array(label.utf8))) }

    func sync(_ s: MemoryStore) -> SyncGroupState { s.snapshot.sync! }

    func kinds(_ r: LanResponder) -> [String] { r.lastReport?.issues.map(\.kind) ?? [] }

    // MARK: features

    func test_features_name_removal_v2_and_the_responder_records_it() throws {
        XCTAssertEqual(LanFeatures.ours, ["collections", "removal-v2", "icons"])
        XCTAssertTrue(LanFeatures.readsRemovalV2(["later", "removal-v2"]))
        XCTAssertFalse(LanFeatures.readsRemovalV2(["collections"]))
        let b = try store("B", peers: ["A"])
        let r = responder(b)
        XCTAssertEqual(try ask(r, "A", .features(LanFeatures.ours)), .features(LanFeatures.ours))
        XCTAssertEqual(sync(b).rekeyPeers, [try id("A")])
        XCTAssertEqual(sync(b).collectionPeers, [try id("A")])
        // An older peer (collections only) leaves rekeyPeers.
        XCTAssertEqual(try ask(r, "A", .features([LanFeatures.collections])), .features(LanFeatures.ours))
        XCTAssertEqual(sync(b).rekeyPeers, [])
    }

    /// Desktop `_serve`: every build answers `features` (only licence-only refuses), also a responder without
    /// collections, so the initiator records it as a rekey peer and can hand it a new key.
    func test_a_responder_without_collections_answers_features_and_records_the_rekey_peer() throws {
        let b = try store("B", peers: ["A"])
        let r = responder(b, collections: false)
        XCTAssertEqual(try ask(r, "A", .features(LanFeatures.ours)), .features(["collections", "removal-v2", "icons"]))
        XCTAssertEqual(sync(b).rekeyPeers, [try id("A")])
        XCTAssertEqual(sync(b).collectionPeers, [try id("A")])
        let free = try store("B", peers: ["A"])
        XCTAssertEqual(try ask(responder(free, licenceOnly: true), "A", .features(LanFeatures.ours)), .error(reason: "bad-message"))
        XCTAssertEqual(sync(free).rekeyPeers, [])
    }

    func test_features_due_once_per_process_for_an_older_peer() throws {
        let a = try store("A", peers: ["B"])
        let bID = try id("B")
        let asked = LanRemoval.FeaturesAsked()
        XCTAssertTrue(LanRemoval.featuresDue(sync(a), bID, asked: asked), "never asked")
        // An older build: collections only. Recorded and noted, so not asked again in this run of the app.
        LanRemoval.recordFeatures([LanFeatures.collections], peerID: bID, store: a, asked: asked)
        XCTAssertEqual(sync(a).collectionPeers, [bID]); XCTAssertEqual(sync(a).rekeyPeers, [])
        XCTAssertFalse(LanRemoval.featuresDue(sync(a), bID, asked: asked))
        XCTAssertTrue(LanRemoval.featuresDue(sync(a), bID, asked: LanRemoval.FeaturesAsked()), "a new run asks once more")
        // A current build: in both lists, never asked again.
        LanRemoval.recordFeatures(LanFeatures.ours, peerID: bID, store: a, asked: asked)
        XCTAssertEqual(sync(a).rekeyPeers, [bID])
        XCTAssertFalse(LanRemoval.featuresDue(sync(a), bID, asked: LanRemoval.FeaturesAsked()))
        // `bad-message` (no features at all): out of both lists.
        LanRemoval.recordFeatures([], peerID: bID, store: a, asked: asked)
        XCTAssertEqual(sync(a).collectionPeers, []); XCTAssertEqual(sync(a).rekeyPeers, [])
    }

    func test_rekey_peer_only_for_a_usable_peer() throws {
        let a = try store("A", peers: ["B"])
        XCTAssertNil(LanRemoval.settingRekeyPeer(try id("C"), capable: true, in: sync(a)), "unlisted")
        XCTAssertNil(LanRemoval.settingRekeyPeer(try id("A"), capable: true, in: sync(a)), "itself")
        XCTAssertEqual(LanRemoval.setRekeyPeer(try id("B"), capable: true, store: a), true)
        XCTAssertEqual(LanRemoval.setRekeyPeer(try id("B"), capable: true, store: a), false, "unchanged")
    }

    // MARK: message vectors

    func test_removal_v2_message_vectors() throws {
        let section = obj(try vec("lan/messages.json")["removal_v2"])
        let lost = try XCTUnwrap((try Vectors.json("removal/records.json")["verify"] as! [[String: Any]])
            .first { $0["name"] as? String == "valid-lost" }?["record_b64"] as? String)
        let conns = arr(section["connections"]).map(obj)
        XCTAssertEqual(conns.count, 2)
        for c in conns {
            XCTAssertEqual(str(c["initiator_device"]), "A"); XCTAssertEqual(str(c["responder_device"]), "B")
            let key = Vectors.hex(str(c["key"]))
            let request = try LanMessages.parse(try LanTests().messagePlain(c, "request", key: key))
            let response = try LanMessages.parse(try LanTests().messagePlain(c, "response", key: key))
            if case .removals(let records) = request {
                XCTAssertEqual(records, [lost]); XCTAssertEqual(response, .removals([]))
            } else {
                let gk2 = try KeyringTests.epochKey("2")
                guard case let .keyUpdate(_, _, _, _, _, noteText) = request else { return XCTFail("\(request)") }
                XCTAssertEqual(request, .keyUpdate(groupID: Self.groupID, epoch: 2, key: Base64.encode(gk2.key),
                                                   keyring: Base64.encode(Array(try Vectors.data("keyring_epoch2.json"))),
                                                   records: [lost], note: noteText))
                XCTAssertEqual(response, .keyOK(epoch: 2))
                // The note of the new epoch, made and signed by A, listing C (round 5, signed vectors).
                let sent = try RotationNote.verify(try Base64.decodeStrict(noteText), gk2)
                XCTAssertEqual(sent.signer, try id("A")); XCTAssertEqual(sent.removed, [try id("C")])
                XCTAssertTrue(sent.signedBy(try identity("A").signingPublicKey))
                XCTAssertFalse(sent.signedBy(try identity("B").signingPublicKey))
            }
        }
        for entry in arr(section["valid"]).map(obj) {
            let plain = Array(str(entry["plaintext"]).utf8)
            let parsed = try LanMessages.parse(plain)
            XCTAssertEqual(try LanMessages.encode(parsed), plain, str(entry["type"]))
            switch (str(entry["type"]), parsed) {
            case ("removals", .removals), ("key-update", .keyUpdate), ("key-ok", .keyOK): break
            default: XCTFail("\(str(entry["type"])): \(parsed)")
            }
        }
        let invalid = arr(section["invalid"]).map(obj)
        XCTAssertEqual(Set(invalid.map { str($0["type"]) }), ["removals", "key-update", "key-ok"])
        for entry in invalid {
            XCTAssertEqual(str(entry["reason"]), "bad-message")
            XCTAssertThrowsError(try LanMessages.parse(Array(str(entry["plaintext"]).utf8)), str(entry["why"])) {
                XCTAssertEqual(($0 as? LanSyncError)?.reason, "bad-message")
            }
        }
    }

    func test_key_update_field_checks() throws {
        func bad(_ text: String) {
            XCTAssertThrowsError(try LanMessages.parse(Array(text.utf8)), text) { XCTAssertEqual(($0 as? LanSyncError)?.reason, "bad-message") }
        }
        let key = Base64.encode([UInt8](repeating: 7, count: 32))
        let ok = #"{"epoch":2,"group_id":"g1","key":"\#(key)","keyring":null,"note":"e30=","records":[],"type":"key-update"}"#
        XCTAssertNoThrow(try LanMessages.parse(Array(ok.utf8)))
        // The note (fix wave R1): strict base64 of 1 byte or more, at most `maxNoteChars` characters; a note that is
        // not a valid rotation note is the receiver's to refuse (`test_the_receiver_checks_the_note`).
        for note in ["null", #""""#, #""not base64!""#, "5", #""e30""#] {
            bad(ok.replacingOccurrences(of: #""note":"e30=""#, with: #""note":\#(note)"#))
        }
        bad(ok.replacingOccurrences(of: #""note":"e30=","#, with: ""))
        XCTAssertEqual(LanMessages.maxNoteChars, 185_688)
        let longest = String(repeating: "A", count: LanMessages.maxNoteChars)
        XCTAssertNoThrow(try LanMessages.parse(Array(ok.replacingOccurrences(of: "e30=", with: longest).utf8)))
        bad(ok.replacingOccurrences(of: "e30=", with: longest + "AAAA"))
        bad(ok.replacingOccurrences(of: #""epoch":2"#, with: #""epoch":0"#))
        bad(ok.replacingOccurrences(of: #""keyring":null"#, with: #""keyring":"""#))
        bad(ok.replacingOccurrences(of: #""keyring":null"#, with: #""keyring":5"#))
        bad(ok.replacingOccurrences(of: #""group_id":"g1""#, with: #""group_id":"not an id""#))
        bad(#"{"records":[""],"type":"removals"}"#)
    }

    // MARK: removals

    func test_a_responder_learns_records_from_the_initiator() throws {
        let b = try store("B", peers: ["A", "C"])
        let r = responder(b)
        let cID = try id("C")
        let aDropsC = try record("A", "C")
        XCTAssertEqual(try ask(r, "A", .removals([aDropsC])), .removals([aDropsC]))
        XCTAssertTrue(LanRemoval.isGone(sync(b), cID))
        XCTAssertEqual(LanPeers.entry(sync(b), cID)?.revoked, true)
        XCTAssertEqual(LanRemoval.initiatorStop(sync(b), peerID: cID), SyncIssue("peer-revoked", cID))
        XCTAssertNil(LanRemoval.initiatorStop(sync(b), peerID: try id("A")))
        // The removed device is refused from now on, and its id is reserved. Removed with a `drop` record, it may still
        // ask `features` and `removals`, so that it learns of its removal (its own records are not merged).
        XCTAssertEqual(try ask(r, "C", .features(LanFeatures.ours)), .features(LanFeatures.ours))
        let before = b.commits
        XCTAssertEqual(try ask(r, "C", .removals([try record("C", "A")])), .removals([aDropsC]))
        XCTAssertEqual(b.commits, before)
        XCTAssertFalse(LanRemoval.isGone(sync(b), try id("A")))
        XCTAssertEqual(try ask(r, "C", .name(deviceID: cID, name: "C")), .error(reason: "revoked"))
        XCTAssertTrue(LanPeers.reservedIDs(sync(b)).contains(cID))
        // A replay changes nothing; an unknown signer's record is skipped.
        let commits = b.commits
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        let forged = Base64.encode(try RemovalRecords.make(identity: stranger, kind: "drop", groupID: Self.groupID,
                                                           deviceID: try id("A"), epoch: 1, issuedAt: t0))
        XCTAssertEqual(try ask(r, "A", .removals([aDropsC, forged])), .removals([aDropsC]))
        XCTAssertEqual(b.commits, commits)
    }

    func test_a_lost_record_refuses_the_device_entirely() throws {
        let b = try store("B", peers: ["A", "C"])
        let r = responder(b)
        let aLosesC = try record("A", "C", kind: "lost")
        XCTAssertEqual(try ask(r, "A", .removals([aLosesC])), .removals([aLosesC]))
        XCTAssertFalse(RemovalRecords.plainlyRemoved(sync(b), try id("C")))
        XCTAssertEqual(try ask(r, "C", .features(LanFeatures.ours)), .error(reason: "revoked"))
        XCTAssertEqual(try ask(r, "C", .removals([])), .error(reason: "revoked"))
    }

    func test_a_lost_wifi_removal_or_an_older_key_refuses_a_dropped_device() throws {
        // Security re-review 2026-11-27: a lost removal without a cloud folder also writes `drop` but sets
        // `lanRemoved` (LIVE-M1); a record older than the key means a password change cut the device off (LIVE-M2).
        let b = try store("B", peers: ["A", "C"])
        let cID = try id("C")
        let aDropsC = try record("A", "C")
        XCTAssertEqual(try ask(responder(b), "A", .removals([aDropsC])), .removals([aDropsC]))
        XCTAssertTrue(RemovalRecords.plainlyRemoved(sync(b), cID))
        var lost = sync(b)
        lost.lanRemoved = true
        XCTAssertFalse(RemovalRecords.plainlyRemoved(lost, cID))
        XCTAssertEqual(try ask(responder(MemoryStore(StoreSnapshot(sync: lost))), "C", .features(LanFeatures.ours)),
                       .error(reason: "revoked"))
        var older = sync(b)
        older.epoch = 2
        XCTAssertFalse(RemovalRecords.plainlyRemoved(older, cID))
        var newer = sync(b)
        newer.removals = [try record("A", "C", epoch: 2)]
        newer.epoch = 2
        XCTAssertTrue(RemovalRecords.plainlyRemoved(newer, cID), "a record of the current key still lets it learn")
    }

    func test_a_record_naming_this_device_stops_wifi_sync() throws {
        let b = try store("B", peers: ["A", "C"])
        let r = responder(b)
        let aID = try id("A")
        // A record of A (whom B trusts) naming B, relayed by C.
        XCTAssertEqual(try ask(r, "C", .removals([try record("A", "B")])), .error(reason: "revoked"))
        XCTAssertEqual(kinds(r), [RemovalRecords.issueKind])
        XCTAssertEqual(RemovalRecords.removedBy(sync(b)), aID)
        XCTAssertTrue(sync(b).lanPeers.allSatisfy { !$0.revoked }, "nothing about B's peers changes")
        XCTAssertEqual(LanRemoval.initiatorStop(sync(b), peerID: aID), SyncIssue(RemovalRecords.issueKind, aID))
        XCTAssertEqual(try ask(r, "A", .features(LanFeatures.ours)), .error(reason: "revoked"))
        XCTAssertEqual(r.lastReport?.issues, [SyncIssue(RemovalRecords.issueKind, aID)])
        XCTAssertNotNil(b.snapshot.sync, "never erased")
    }

    func test_licence_only_answers_the_new_messages_bad_message() throws {
        let b = try store("B", peers: ["A"])
        let r = responder(b, licenceOnly: true)
        XCTAssertEqual(try ask(r, "A", .removals([])), .error(reason: "bad-message"))
        XCTAssertEqual(try ask(r, "A", keyUpdate(epoch: 2, key: try KeyringTests.epochKey("2").key)), .error(reason: "bad-message"))
        XCTAssertEqual(sync(b).epoch, 1)
    }

    // MARK: key handover (receiver)

    /// `lan/messages.json` connection 5: A's recorded `key-update` is taken by B (no key file) with `key-ok`.
    func test_recorded_key_update_is_accepted() throws {
        let c = obj(arr(obj(try vec("lan/messages.json")["removal_v2"])["connections"])[1])
        let request = try LanTests().messagePlain(c, "request", key: Vectors.hex(str(c["key"])))
        let b = try store("B", peers: ["A"])
        let r = responder(b)
        XCTAssertEqual(try LanMessages.parse(r.serve(peer: try lanPeer("A"), request: request)), .keyOK(epoch: 2))
        let gk2 = try KeyringTests.epochKey("2")
        XCTAssertEqual(sync(b).epoch, 2); XCTAssertEqual(sync(b).key, gk2.key)
        XCTAssertEqual(sync(b).removals.count, 1)
        XCTAssertEqual(LanRemoval.peerEpoch(sync(b), try id("A")), 2)
        XCTAssertEqual(r.lastReport?.wrote, true)
        // The note is held and bound: A, its signer, is a trusted Wi-Fi peer of B (round 5).
        guard case let .keyUpdate(_, _, _, _, _, noteText) = try LanMessages.parse(request) else { return XCTFail() }
        XCTAssertEqual(sync(b).rotationNote, try Base64.decodeStrict(noteText))
        XCTAssertTrue(sync(b).noteBound)
        XCTAssertEqual(RemovalRecords.heldNote(sync(b))?.removed, [try id("C")])
    }

    func test_key_update_only_for_one_epoch_ahead() throws {
        let b = try store("B", peers: ["A"])
        let r = responder(b)
        for epoch: Int64 in [3, 1] {
            XCTAssertEqual(try ask(r, "A", keyUpdate(epoch: epoch, key: randomKey("k\(epoch)"))), .error(reason: "peer-epoch-behind"))
        }
        XCTAssertEqual(sync(b).epoch, 1)
        XCTAssertEqual(kinds(r), ["epoch-behind"])
    }

    func test_key_update_refused_from_a_peer_named_in_a_record() throws {
        let b = try store("B", peers: ["A", "C"])
        let r = responder(b)
        // C sends a next key with a record (signed by A, trusted by B) that names C: the record is kept, the key not.
        XCTAssertEqual(try ask(r, "C", keyUpdate(epoch: 2, key: randomKey("c"), records: [try record("A", "C")])),
                       .error(reason: "peer-epoch-behind"))
        XCTAssertEqual(sync(b).epoch, 1)
        XCTAssertTrue(LanRemoval.isGone(sync(b), try id("C")))
        // A record naming the sender refuses the key even when B does not accept it (unknown signer).
        let b2 = try store("B", peers: ["A"])
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        let forged = Base64.encode(try RemovalRecords.make(identity: stranger, kind: "lost", groupID: Self.groupID,
                                                           deviceID: try id("A"), epoch: 2, issuedAt: t0))
        XCTAssertEqual(try ask(responder(b2), "A", keyUpdate(epoch: 2, key: randomKey("a"), records: [forged])),
                       .error(reason: "peer-epoch-behind"))
        XCTAssertEqual(sync(b2).epoch, 1); XCTAssertEqual(sync(b2).removals, [])
    }

    /// The message's records are saved before the key is looked at; when that save fails no key is taken and no
    /// `key-ok` goes back (desktop: `apply_incoming` raises).
    func test_key_update_stops_when_its_records_cannot_be_saved() throws {
        let inner = try store("B", peers: ["A", "C"])
        let b = RefusingStore(inner)
        let r = LanResponder(store: b, installID: Self.install,
                             counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: 0)),
                             random: SystemRandomSource(), clock: FixedClock(now: t0), collections: true)
        let gk2 = try KeyringTests.epochKey("2")
        XCTAssertEqual(try LanMessages.parse(r.serve(peer: try lanPeer("A"), request: try LanMessages.encode(
            keyUpdate(epoch: 2, key: gk2.key, records: [try record("A", "C")])))), .error(reason: "local-data"))
        XCTAssertEqual(r.lastReport?.issues.map(\.kind), ["local-data"])
        XCTAssertEqual(sync(inner).epoch, 1); XCTAssertEqual(sync(inner).removals, [])
        let (accepted, issues) = LanRemoval.acceptKeyUpdate(store: b, peerID: try id("A"), groupID: Self.groupID, epoch: 2,
                                                            key: Base64.encode(gk2.key), keyring: nil,
                                                            records: [try record("A", "C")],
                                                            note: Base64.encode(try note(epoch: 2, key: gk2.key)))
        XCTAssertFalse(accepted); XCTAssertEqual(issues.map(\.kind), ["local-data"])
        XCTAssertEqual(sync(inner).epoch, 1)
    }

    func test_key_update_refused_from_a_revoked_peer() throws {
        let b = try store("B", peers: ["A"])
        var snap = b.snapshot; snap.sync!.lanPeers[0].revoked = true; b.snapshot = snap
        XCTAssertEqual(try ask(responder(b), "A", keyUpdate(epoch: 2, key: randomKey("a"))), .error(reason: "revoked"))
        XCTAssertEqual(sync(b).epoch, 1)
        // The receiver rule on its own refuses it as well.
        XCTAssertEqual(LanRemoval.acceptKeyUpdate(store: b, peerID: try id("A"), groupID: Self.groupID, epoch: 2,
                                                  key: Base64.encode(randomKey("a")), keyring: nil, records: [],
                                                  note: Base64.encode(try note(epoch: 2, key: randomKey("a")))).0, false)
    }

    func test_key_update_with_a_key_file_must_chain() throws {
        let ring1 = Array(try Vectors.data("keyring_epoch1.json")), ring2 = Array(try Vectors.data("keyring_epoch2.json"))
        let gk2 = try KeyringTests.epochKey("2")
        let b = try store("B", peers: ["A"], keyring: ring1)
        let r = responder(b)
        let cases: [(LanMessage, String)] = try [
            (keyUpdate(epoch: 2, key: gk2.key), "B holds a key file: one is required"),
            (keyUpdate(epoch: 2, key: randomKey("x"), keyring: ring2), "the key is not the key file's"),
            (keyUpdate(epoch: 2, key: gk2.key, keyring: Array("not a key file".utf8)), "not a key file"),
            (keyUpdate(epoch: 2, key: gk2.key, keyring: ring1), "the epoch-1 key file"),
        ]
        for (message, why) in cases {
            XCTAssertEqual(try ask(r, "A", message), .error(reason: "peer-epoch-behind"), why)
            XCTAssertEqual(sync(b).epoch, 1, why)
        }
        XCTAssertEqual(try ask(r, "A", keyUpdate(epoch: 2, key: gk2.key, keyring: ring2)), .keyOK(epoch: 2))
        let st = sync(b)
        XCTAssertEqual(st.epoch, 2); XCTAssertEqual(st.key, gk2.key); XCTAssertEqual(st.keyring, ring2)
        XCTAssertEqual(st.membersEpoch, 2)
        XCTAssertEqual(Set(st.members), [try id("A"), try id("B")], "C left with the key change")
        XCTAssertNotNil(st.rotationNote); XCTAssertTrue(st.noteBound, "A, the signer, is a trusted Wi-Fi peer")
    }

    // MARK: key handover: the rotation note (fix wave R1, round 5)

    /// Desktop `test_the_receiver_checks_the_note`: no key without a rotation note of the new epoch, valid under the
    /// sent key, that lists neither the receiver nor the sender; a good one is held with the key.
    func test_the_receiver_checks_the_note() throws {
        let b = try store("B", peers: ["A"])
        let r = responder(b)
        let key = randomKey("k2")
        let cases: [(LanMessage, String)] = try [
            (keyUpdate(epoch: 2, key: key, removed: [try id("B")]), "names the receiver"),
            (keyUpdate(epoch: 2, key: key, removed: [try id("A")], signer: try identity("C")), "names the sender"),
            (keyUpdate(epoch: 2, key: key, note: try note(epoch: 2, key: randomKey("other"))), "another key"),
            (keyUpdate(epoch: 2, key: key, note: try note(epoch: 3, key: key)), "another epoch"),
            (keyUpdate(epoch: 2, key: key, note: Array("{}".utf8)), "not a note"),
        ]
        for (message, why) in cases {
            XCTAssertEqual(try ask(r, "A", message), .error(reason: "peer-epoch-behind"), why)
            XCTAssertEqual(sync(b).epoch, 1, why); XCTAssertNil(sync(b).rotationNote, why)
        }
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        let good = try note(epoch: 2, key: key, removed: [stranger.deviceID])
        XCTAssertEqual(try ask(r, "A", try keyUpdate(epoch: 2, key: key, note: good)), .keyOK(epoch: 2))
        XCTAssertEqual(sync(b).epoch, 2); XCTAssertEqual(sync(b).key, key); XCTAssertEqual(sync(b).rotationNote, good)
        XCTAssertTrue(sync(b).noteBound, "A, its signer, is a trusted Wi-Fi peer of B")
    }

    /// Desktop `test_a_note_signed_by_a_removed_device_takes_the_key_but_has_no_authority` (round 5, R4-I1): B
    /// removed C (plain); A hands on a key change whose note C signed. B takes the key (the handover is the accepted
    /// Wi-Fi race), but the note is held unbound: it refuses and voids nothing, B's record still counts. The same for
    /// a note signed by a device B does not know.
    func test_a_note_signed_by_a_removed_or_unknown_device_takes_the_key_but_has_no_authority() throws {
        let cID = try id("C")
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        for signer in [try identity("C"), stranger] {
            let b = try store("B", peers: ["A", "C"])
            XCTAssertTrue(try LanRemoval.dropPeers([cID], store: b, installID: Self.install, now: t0))
            let key = randomKey("k2")
            let signed = try note(epoch: 2, key: key, signer: signer)
            XCTAssertEqual(try ask(responder(b), "A", try keyUpdate(epoch: 2, key: key, note: signed)), .keyOK(epoch: 2),
                           signer.deviceID)
            let st = sync(b)
            XCTAssertEqual(st.epoch, 2); XCTAssertEqual(st.rotationNote, signed)
            XCTAssertFalse(st.noteBound, signer.deviceID)
            XCTAssertNotNil(RemovalRecords.heldNote(st), "held: it still gates the handover on")
            XCTAssertNil(RemovalRecords.boundNote(st))
            XCTAssertEqual(RemovalRecords.removedDeviceIDs(st), [cID])
        }
    }

    /// Round 5: the message's records are merged before the note's authority is decided, so a record in the same
    /// message naming the note's signer leaves the note unbound (which came first is unknown).
    func test_a_record_naming_the_signer_in_the_same_message_leaves_the_note_unbound() throws {
        let b = try store("B", peers: ["A", "C"])
        let key = randomKey("k2")
        let signed = try note(epoch: 2, key: key, signer: try identity("C"))
        XCTAssertEqual(try ask(responder(b), "A", try keyUpdate(epoch: 2, key: key, records: [try record("A", "C")],
                                                                note: signed)), .keyOK(epoch: 2))
        XCTAssertEqual(sync(b).epoch, 2); XCTAssertEqual(sync(b).rotationNote, signed)
        XCTAssertFalse(sync(b).noteBound)
        XCTAssertTrue(LanRemoval.isGone(sync(b), try id("C")))
    }

    // MARK: merge reports over Wi-Fi

    /// Desktop `test_a_refused_record_naming_this_device_is_reported`: C (removed) removes B; A relays it.
    func test_a_refused_record_naming_this_device_is_reported() throws {
        let b = try store("B", peers: ["A", "C"])
        let r = responder(b)
        let cID = try id("C")
        let aDropsC = try record("A", "C")
        XCTAssertEqual(try ask(r, "A", .removals([aDropsC])), .removals([aDropsC]))
        XCTAssertEqual(try ask(r, "A", .removals([try record("C", "B")])), .removals([aDropsC]))
        XCTAssertEqual(r.lastReport?.issues, [SyncIssue("removal-refused", cID)])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(sync(b)), [cID])
        XCTAssertNil(RemovalRecords.removedBy(sync(b)))
        // Round 5 (R4-M2): C's record removing A, a current member here, is refused and named once. B itself removed
        // C (with A's record C's would be its mirror: a conflict, both out).
        let b2 = try store("B", peers: ["A", "C"])
        var snap = b2.snapshot
        let bDropsC = try record("B", "C")
        snap.sync!.removals = [bDropsC]
        b2.snapshot = snap
        let r2 = responder(b2)
        XCTAssertEqual(try ask(r2, "A", .removals([try record("C", "A")])), .removals([bDropsC]))
        XCTAssertEqual(r2.lastReport?.issues, [SyncIssue("removal-refused-member", cID)])
        XCTAssertFalse(LanRemoval.isGone(sync(b2), try id("A")))
    }

    /// Desktop `test_a_held_note_refuses_the_lost_devices_records_over_wifi`: A's own rotation listed C (the note
    /// came with the key: bound); C's record removing A, a mirror of A's, is refused on A.
    func test_a_held_note_refuses_the_lost_devices_records_over_wifi() throws {
        let a = try store("A", peers: ["B", "C"], epoch: 2)
        let cID = try id("C")
        var snap = a.snapshot
        snap.sync!.rotationNote = try note(epoch: 2, key: try KeyringTests.epochKey("2").key, removed: [cID])
        snap.sync!.noteBound = true
        snap.sync!.removals = [try record("A", "C", epoch: 2)]
        a.snapshot = snap
        let r = responder(a)
        XCTAssertEqual(try ask(r, "B", .removals([try record("C", "A", epoch: 2)])), .removals(snap.sync!.removals))
        XCTAssertEqual(r.lastReport?.issues, [SyncIssue("removal-refused", cID)])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(sync(a)), [cID])
        XCTAssertNil(RemovalRecords.removedBy(sync(a)))
    }

    /// Desktop `test_a_bound_note_loses_its_authority_over_wifi_and_that_is_saved` (re-review R5-M1): B holds a bound
    /// note signed by C that lists dev-x; A's record removing C arrives over Wi-Fi: B accepts it, the binding is gone
    /// for good (saved, reported once). (Round 7: a listed device outside the key file could not end it.)
    func test_a_bound_note_loses_its_authority_over_wifi_and_that_is_saved() throws {
        let b = try store("B", peers: ["A", "C"])
        let cID = try id("C")
        var snap = b.snapshot
        snap.sync!.rotationNote = try note(epoch: 1, key: try KeyringTests.epochKey("1").key, removed: ["dev-x"],
                                           signer: try identity("C"))
        snap.sync!.noteBound = true
        b.snapshot = snap
        XCTAssertNotNil(RemovalRecords.boundNote(sync(b)))
        func send(_ records: [String]) throws -> [String] {
            let r = responder(b)
            guard case .removals = try ask(r, "A", .removals(records)) else { XCTFail("no removals reply"); return [] }
            return kinds(r)
        }
        let dropped = try send([try record("A", "C")])
        XCTAssertTrue(dropped.contains("removal-note-dropped"), "\(dropped)")
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(sync(b)).contains(cID)); XCTAssertFalse(sync(b).noteBound)
        XCTAssertNotNil(sync(b).rotationNote, "still gates the handover")
        let again = try send([try record("A", "C"), try record("A", "dev-y")])
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(sync(b)).contains("dev-y"))
        XCTAssertFalse(again.contains("removal-note-dropped"), "reported once")
    }

    /// Desktop `test_drop_lan_peers_over_quota_fails_before_any_write` (review M1).
    func test_drop_lan_peers_over_quota_fails_before_any_write() throws {
        let a = try store("A", peers: ["B"])
        let me = try identity("A")
        let filler = try (0..<RemovalRecords.maxPerSigner).map { i in
            try RemovalRecords.make(identity: me, kind: "drop", groupID: Self.groupID,
                                    deviceID: try DeviceIdentity.generate(random: DetRand("filler-\(i)")).deviceID,
                                    epoch: 1, issuedAt: t0)
        }
        let full = RemovalRecords.apply(sync(a), incoming: filler, selfID: me.deviceID).state
        XCTAssertEqual(full.removals.count, RemovalRecords.maxPerSigner)
        var snap = a.snapshot; snap.sync = full; a.snapshot = snap
        let commits = a.commits
        XCTAssertThrowsError(try LanRemoval.dropPeers([try id("B")], store: a, installID: Self.install, now: t0)) {
            XCTAssertEqual(($0 as? LanSyncError)?.reason, "removal-records-full")
        }
        XCTAssertEqual(sync(a), full); XCTAssertEqual(a.commits, commits)
        XCTAssertEqual(LanPeers.entry(sync(a), try id("B"))?.revoked, false)
    }

    // MARK: key handover (sender)

    /// Responder one epoch ahead: A's recorded view (epoch 1, chunk 0) gets `key-update` instead of `epoch-behind`,
    /// but only when A is in `rekeyPeers`. The view's epoch is noted as `seen_epoch` either way.
    func test_responder_ahead_answers_a_view_with_key_update() throws {
        let conns = arr(try vec("lan/messages.json")["connections"]).map(obj)
        let view = try LanTests().messagePlain(conns[0], "request", key: Vectors.hex(str(conns[0]["key"])))
        let aID = try id("A")
        let old = try store("B", peers: ["A"], epoch: 2)
        let r1 = responder(old)
        XCTAssertEqual(try LanMessages.parse(r1.serve(peer: try lanPeer("A"), request: view)), .error(reason: "epoch-behind"))
        XCTAssertEqual(kinds(r1), ["peer-epoch-behind"])
        XCTAssertEqual(LanRemoval.peerEpoch(sync(old), aID), 1)

        let b = try store("B", peers: ["A"], epoch: 2)
        var snap = b.snapshot; snap.sync!.rekeyPeers = [aID]; b.snapshot = snap
        // No rotation note held for this epoch (an older build's rotation): no handover (fix wave R1).
        let r2 = responder(b)
        XCTAssertEqual(try LanMessages.parse(r2.serve(peer: try lanPeer("A"), request: view)), .error(reason: "epoch-behind"))
        XCTAssertEqual(kinds(r2), ["peer-epoch-behind"])
        let gk2 = try KeyringTests.epochKey("2")
        let held = try note(epoch: 2, key: gk2.key, signer: try identity("B"))
        snap = b.snapshot; snap.sync!.rotationNote = held; b.snapshot = snap
        XCTAssertEqual(try LanMessages.parse(responder(b).serve(peer: try lanPeer("A"), request: view)),
                       .keyUpdate(groupID: Self.groupID, epoch: 2, key: Base64.encode(gk2.key), keyring: nil, records: [],
                                  note: Base64.encode(held)))
        XCTAssertEqual(LanRemoval.peerEpoch(sync(b), aID), 1)
    }

    func test_no_key_update_to_a_removed_peer() throws {
        let a = try store("A", peers: ["B"], epoch: 2)
        let bID = try id("B")
        let gk2 = try KeyringTests.epochKey("2")
        var ok = sync(a); ok.rekeyPeers = [bID]
        XCTAssertNil(LanRemoval.keyUpdateMessage(ok, peerID: bID, peerAt: 1), "no rotation note held: no handover")
        ok.rotationNote = try note(epoch: 2, key: gk2.key)
        guard case .keyUpdate(_, let epoch, _, _, _, let noteText)? = LanRemoval.keyUpdateMessage(ok, peerID: bID, peerAt: 1)
        else { return XCTFail("a usable rekey peer one epoch behind gets the key") }
        XCTAssertEqual(epoch, 2); XCTAssertEqual(try Base64.decodeStrict(noteText), ok.rotationNote)
        // The note must be of this epoch and key, and must not name the peer (fix wave R1).
        let others: [([UInt8], String)] = [(try note(epoch: 2, key: randomKey("other")), "another key"),
                                           (try note(epoch: 1, key: gk2.key), "another epoch"),
                                           (try note(epoch: 2, key: gk2.key, removed: [bID]), "names the peer")]
        for (held, why) in others {
            var other = ok; other.rotationNote = held
            XCTAssertNil(LanRemoval.keyUpdateMessage(other, peerID: bID, peerAt: 1), why)
        }
        XCTAssertNil(LanRemoval.keyUpdateMessage(ok, peerID: bID, peerAt: 0))
        XCTAssertNil(LanRemoval.keyUpdateMessage(ok, peerID: bID, peerAt: 2))
        XCTAssertNil(LanRemoval.keyUpdateMessage(ok, peerID: bID, peerAt: nil))
        var notRekey = ok; notRekey.rekeyPeers = []
        XCTAssertNil(LanRemoval.keyUpdateMessage(notRekey, peerID: bID, peerAt: 1))
        var revoked = ok; revoked.lanPeers[0].revoked = true
        XCTAssertNil(LanRemoval.keyUpdateMessage(revoked, peerID: bID, peerAt: 1), "the revoked entry alone refuses it")
        // The record alone refuses it (the entry put back unrevoked and in rekeyPeers after the record).
        var withRecord = RemovalRecords.apply(ok, incoming: [try Base64.decodeStrict(try record("A", "B", epoch: 2))],
                                              selfID: ok.deviceID).state
        withRecord.lanPeers = ok.lanPeers; withRecord.rekeyPeers = [bID]
        XCTAssertNil(LanRemoval.keyUpdateMessage(withRecord, peerID: bID, peerAt: 1))
    }

    func test_seen_epoch_is_noted_once() throws {
        let a = try store("A", peers: ["B"])
        let bID = try id("B")
        XCTAssertNil(LanRemoval.peerEpoch(sync(a), bID))
        XCTAssertTrue(LanRemoval.notePeerEpoch(bID, epoch: 1, store: a))
        XCTAssertFalse(LanRemoval.notePeerEpoch(bID, epoch: 1, store: a), "unchanged")
        XCTAssertFalse(LanRemoval.notePeerEpoch(try id("C"), epoch: 1, store: a), "unlisted")
        XCTAssertEqual(LanRemoval.peerEpoch(sync(a), bID), 1)
        XCTAssertEqual(sync(a).lanPeers[0].extras[LanRemoval.seenEpochField], .int(1))
    }

    // MARK: plain removal of Wi-Fi peers

    func test_drop_lan_peers_writes_one_record_per_device() throws {
        let a = try store("A", peers: ["B", "C"])
        let aID = try id("A"), bID = try id("B"), cID = try id("C")
        XCTAssertTrue(try LanRemoval.dropPeers([bID], store: a, installID: Self.install, now: t0))
        let only = try sync(a).removals.map { try RemovalRecords.parse(try Base64.decodeStrict($0)) }
        XCTAssertEqual(only.map(\.kind), ["drop"]); XCTAssertEqual(only.map(\.deviceID), [bID])
        XCTAssertEqual(only.map(\.signer), [aID]); XCTAssertEqual(only.map(\.epoch), [1]); XCTAssertEqual(only.map(\.issuedAt), [t0])
        XCTAssertEqual(LanPeers.entry(sync(a), bID)?.revoked, true)
        // Again, or with another device: the first record per device stays.
        XCTAssertTrue(try LanRemoval.dropPeers([bID, cID], store: a, installID: Self.install, now: t0 + 5))
        let recs = try sync(a).removals.map { try RemovalRecords.parse(try Base64.decodeStrict($0)) }
        XCTAssertEqual(recs.map(\.deviceID), [bID, cID]); XCTAssertEqual(recs.map(\.issuedAt), [t0, t0 + 5])
        XCTAssertFalse(try LanRemoval.dropPeers([bID], store: a, installID: Self.install, now: t0 + 9), "nothing to change")
        func reason(_ f: () throws -> Any) -> String? {
            do { _ = try f(); return nil } catch let e as LanSyncError { return e.reason } catch { return "other: \(error)" }
        }
        XCTAssertEqual(reason { try LanRemoval.dropPeers([aID], store: a, installID: Self.install, now: t0) }, "cannot-remove-self")
        XCTAssertEqual(reason { try LanRemoval.dropPeers(["not-a-peer"], store: a, installID: Self.install, now: t0) }, "not-member")
        XCTAssertEqual(reason { try LanRemoval.dropPeers([cID], store: a, installID: "other", now: t0) }, "rejoin-required")
    }

    func test_enrollment_reserves_an_id_with_a_record() throws {
        let a = try store("A", peers: [])
        let kept = try DeviceIdentity.generate(random: DetRand("kept"))
        let applied = RemovalRecords.apply(sync(a), incoming: [try Base64.decodeStrict(try record("A", kept.deviceID))],
                                           selfID: try id("A"))
        let state = applied.state
        XCTAssertFalse(applied.new.isEmpty)
        XCTAssertFalse(state.lanPeers.contains { $0.deviceID == kept.deviceID })
        XCTAssertTrue(LanPeers.reservedIDs(state).contains(kept.deviceID))
    }

    // MARK: the phone's QR-paired host (Task 9)

    /// The phone pins its host in the Keychain, not in `lanPeers`: passed as `host`, it is a usable peer (rekey peer,
    /// key handover both ways) and its `seen_epoch` lives in `hostSeenEpoch`; its pinned key (`paired`) makes it a
    /// trusted record signer, as a listed Wi-Fi peer on the desktop and Android. Without `host` nothing changes.
    func test_the_unlisted_paired_host_is_a_peer_only_when_named() throws {
        let phone = try store("A", peers: [])
        let host = try id("B")
        let b = try identity("B")
        let hostPeer = PinnedPeer(deviceID: host, groupID: Self.groupID, signingPublic: b.signingPublicKey,
                                  exchangePublic: b.exchangePublicKey, endpoint: nil)
        XCTAssertEqual(LanRemoval.pairedHost(hostPeer, host), hostPeer)
        XCTAssertNil(LanRemoval.pairedHost(hostPeer, nil))
        XCTAssertNil(LanRemoval.pairedHost(hostPeer, try id("C")))
        XCTAssertNil(RemovalRecords.trustedSigners(sync(phone))[host], "not listed")
        XCTAssertEqual(RemovalRecords.trustedSigners(sync(phone), paired: hostPeer)[host], b.signingPublicKey)
        var otherGroup = sync(phone); otherGroup.groupID = "another-group"
        XCTAssertNil(RemovalRecords.trustedSigners(otherGroup, paired: hostPeer)[host], "another group's pin")
        XCTAssertNil(LanRemoval.settingRekeyPeer(host, capable: true, in: sync(phone)), "unlisted, not named")
        XCTAssertEqual(LanRemoval.setRekeyPeer(host, capable: true, store: phone, host: host), true)
        XCTAssertEqual(sync(phone).rekeyPeers, [host])
        XCTAssertFalse(LanRemoval.notePeerEpoch(host, epoch: 1, store: phone), "unlisted, not named")
        XCTAssertTrue(LanRemoval.notePeerEpoch(host, epoch: 1, store: phone, host: host))
        XCTAssertEqual(sync(phone).hostSeenEpoch, [host: 1])
        XCTAssertEqual(LanRemoval.peerEpoch(sync(phone), host), 1)
        XCTAssertNil(LanRemoval.notingPeerEpoch(try id("C"), epoch: 1, in: sync(phone), host: host), "another unlisted id")
        // The host's key-update is refused unless the host is named, then taken.
        let gk2 = try KeyringTests.epochKey("2")
        let hostNote = Base64.encode(try note(epoch: 2, key: gk2.key, signer: try identity("B")))
        let refused = LanRemoval.acceptKeyUpdate(store: phone, peerID: host, groupID: Self.groupID, epoch: 2,
                                                 key: Base64.encode(gk2.key), keyring: nil, records: [], note: hostNote)
        XCTAssertFalse(refused.0); XCTAssertEqual(sync(phone).epoch, 1)
        let before = phone.snapshot
        let unpinned = LanRemoval.acceptKeyUpdate(store: phone, peerID: host, groupID: Self.groupID, epoch: 2,
                                                  key: Base64.encode(gk2.key), keyring: nil, records: [], note: hostNote,
                                                  host: host)
        XCTAssertTrue(unpinned.0, "\(unpinned.1)")
        XCTAssertFalse(sync(phone).noteBound, "without its pinned key the host is no trusted signer")
        phone.snapshot = before
        let taken = LanRemoval.acceptKeyUpdate(store: phone, peerID: host, groupID: Self.groupID, epoch: 2,
                                               key: Base64.encode(gk2.key), keyring: nil, records: [], note: hostNote,
                                               host: host, paired: hostPeer)
        XCTAssertTrue(taken.0, "\(taken.1)")
        XCTAssertEqual(sync(phone).epoch, 2); XCTAssertEqual(sync(phone).key, gk2.key)
        XCTAssertEqual(sync(phone).hostSeenEpoch, [host: 2])
        // The note is held (it gates the handover on) and bound: its signer, the host, is a trusted record signer
        // through its pinned key (round 5 authority, as the desktop's listed Wi-Fi peer).
        XCTAssertEqual(sync(phone).rotationNote, try Base64.decodeStrict(hostNote))
        XCTAssertTrue(sync(phone).noteBound)
        // The host's records count with its pinned key, and only with it.
        let hostRecord = try record("B", "dev-x", epoch: 2)
        let unknown = LanRemoval.applyIncoming([hostRecord], store: phone)
        XCTAssertEqual(unknown.new, []); XCTAssertFalse(RemovalRecords.removedDeviceIDs(sync(phone)).contains("dev-x"))
        let accepted = LanRemoval.applyIncoming([hostRecord], store: phone, paired: hostPeer)
        XCTAssertEqual(accepted.new.map(\.deviceID), ["dev-x"])
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(sync(phone)).contains("dev-x"))
        // The phone ahead hands the host its key (sender rule, host named), with the held note.
        var ahead = sync(phone)
        ahead.hostSeenEpoch = [host: 1]
        XCTAssertNil(LanRemoval.keyUpdateMessage(ahead, peerID: host, peerAt: LanRemoval.peerEpoch(ahead, host)))
        XCTAssertNotNil(LanRemoval.keyUpdateMessage(ahead, peerID: host, peerAt: LanRemoval.peerEpoch(ahead, host), host: host))
        // A listed entry wins over `host`: a revoked one stays refused.
        let listed = try store("A", peers: ["B"])
        var snap = listed.snapshot; snap.sync!.lanPeers[0].revoked = true; listed.snapshot = snap
        XCTAssertNil(LanRemoval.settingRekeyPeer(host, capable: true, in: sync(listed), host: host))
        XCTAssertNil(LanRemoval.notingPeerEpoch(host, epoch: 1, in: sync(listed), host: host))
        // A record naming the host refuses it as well.
        var gone = sync(phone)
        gone.removals = [try record("A", "B", epoch: 2)]
        XCTAssertTrue(LanRemoval.isGone(gone, host))
        XCTAssertNil(LanRemoval.keyUpdateMessage(gone, peerID: host, peerAt: 1, host: host))
        XCTAssertEqual(LanRemoval.initiatorStop(gone, peerID: host), SyncIssue("peer-revoked", host))
    }

    /// Review leftover: the peer is noted as asked only when both lists were saved (the desktop raises before
    /// `note_features_asked`), so a failed save asks again on the next exchange.
    func test_features_are_noted_as_asked_only_when_both_saves_succeed() throws {
        let inner = try store("A", peers: ["B"])
        let bID = try id("B")
        var snap = inner.snapshot; snap.sync!.collectionPeers = [bID]; inner.snapshot = snap
        let asked = LanRemoval.FeaturesAsked()
        XCTAssertFalse(LanRemoval.recordFeatures(LanFeatures.ours, peerID: bID, store: ReadOnlyStore(inner), asked: asked))
        XCTAssertEqual(sync(inner).rekeyPeers, [])
        XCTAssertTrue(LanRemoval.featuresDue(sync(inner), bID, asked: asked), "not noted: asked again")
        XCTAssertTrue(LanRemoval.recordFeatures([LanFeatures.collections], peerID: bID, store: inner, asked: asked))
        XCTAssertFalse(LanRemoval.featuresDue(sync(inner), bID, asked: asked), "nothing to change counts as saved")
    }

    /// Key material never reaches text: a `key-update` (and the group key and state) interpolated, described or turned
    /// into a reply issue shows no key or keyring bytes.
    func test_key_material_never_appears_in_text() throws {
        let key = randomKey("secret-key"), ring = randomKey("secret-keyring") + randomKey("more")
        let message = try keyUpdate(epoch: 2, key: key, keyring: ring, records: [try record("A", "C")])
        let secrets = [Base64.encode(key), Base64.encode(ring), key.map { String(format: "%02x", $0) }.joined()]
        let gk = try GroupKey(groupID: Self.groupID, epoch: 2, key: key)
        var state = sync(try store("A", peers: ["B"]))
        state.key = key; state.keyring = ring
        let issue = LanClient.replyIssue(message)
        let texts = [message.description, message.debugDescription, String(describing: message), "\(message)",
                     String(reflecting: message), issue.detail, issue.description, "\(gk)", String(reflecting: gk),
                     "\(state)", String(reflecting: state), SyncIssue(issue.reason, issue.detail).detail]
        for text in texts {
            for secret in secrets { XCTAssertFalse(text.contains(secret), text) }
            XCTAssertFalse(text.contains(String(describing: key)), text)
        }
        XCTAssertEqual(issue.reason, "bad-reply")
        XCTAssertEqual(issue.detail, "unexpected key-update")
    }

    /// A peer's `key-mismatch` reply is named by that peer (desktop `lan_sync` raises it with `peer_id`), so the
    /// report says which device holds the other key; the other mapped replies keep no detail.
    func test_a_key_mismatch_reply_names_the_peer() {
        XCTAssertEqual(LanClient.replyIssue(.error(reason: "key-mismatch"), peerID: "dev-mac"),
                       LanSyncError("key-mismatch", "dev-mac"))
        XCTAssertEqual(LanClient.replyIssue(.error(reason: "key-mismatch")), LanSyncError("key-mismatch"))
        XCTAssertEqual(LanClient.replyIssue(.error(reason: "epoch-behind"), peerID: "dev-mac"),
                       LanSyncError("epoch-behind"))
        XCTAssertEqual(LanClient.replyIssue(.error(reason: "rejoin-required"), peerID: "dev-mac"),
                       LanSyncError("peer-rejoin-required"))
    }
}

/// A store that refuses every commit.
final class ReadOnlyStore: ItemStore, @unchecked Sendable {
    let inner: MemoryStore
    init(_ inner: MemoryStore) { self.inner = inner }
    func load() throws -> StoreSnapshot { try inner.load() }
    func commit(_ change: StoreChange) throws { throw FolderSyncError("busy", "refused by the test") }
}

/// A store that refuses to save a change of `removals` (a commit race with the host, a full disk).
final class RefusingStore: ItemStore, @unchecked Sendable {
    let inner: MemoryStore
    init(_ inner: MemoryStore) { self.inner = inner }
    func load() throws -> StoreSnapshot { try inner.load() }
    func commit(_ change: StoreChange) throws {
        if change.sync?.removals != inner.snapshot.sync?.removals { throw FolderSyncError("busy", "refused by the test") }
        try inner.commit(change)
    }
}
