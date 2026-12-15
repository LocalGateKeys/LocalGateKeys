import XCTest
import Foundation
@testable import LGKCore

/// Removal records in the sync group state: `RemovalRecords.apply` reports, the rotation note (bound, adopting,
/// voiding) and its authority (`noteAuthority`, security re-review R4-I1), and `removal-refused-member` (R4-M2).
/// Mirrors the apply and round 5 parts of `tests/test_removal_records_state.py`. The keyring and identities are the
/// shared vectors: the epoch-1 keyring lists A, B and C; this device is A.
final class RemovalRecordsStateTests: XCTestCase {
    static let group = RemovalRecordsTests.group
    static let key = [UInt8](repeating: 7, count: 32)

    static func id(_ n: String) -> String { ["A": KeyringTests.A, "B": KeyringTests.B, "C": KeyringTests.C][n] ?? n }

    static func record(_ signer: String, _ device: String) throws -> [UInt8] {
        try RemovalRecordsTests.record(signer, device)
    }

    static func lanPeer(_ deviceID: String, _ who: String) throws -> LanPeer {
        let i = try KeyringTests.identity(who)
        return LanPeer(deviceID: deviceID, groupID: group, name: deviceID, signingPublic: i.signingPublicKey,
                       exchangePublic: i.exchangePublicKey)
    }

    /// This device A at epoch 1 with the vector keyring; `pin`: the members' keys pinned (a folder run did).
    static func state(pin: Bool = true, _ change: (inout SyncGroupState) -> Void = { _ in }) throws -> SyncGroupState {
        var s = SyncGroupState(groupID: group, epoch: 1, key: key, identity: try KeyringTests.identity("A"),
                               installID: "install-a", membersEpoch: 1, members: ["A", "B", "C"].map(id),
                               keyring: Array(try Vectors.data("keyring_epoch1.json")))
        change(&s)
        return pin ? RemovalRecords.pinSigners(s) : s
    }

    static func applied(_ s: SyncGroupState, _ incoming: [[UInt8]]) -> SyncGroupState {
        RemovalRecords.apply(s, incoming: incoming, selfID: s.deviceID).state
    }

    static func gk(_ s: SyncGroupState) throws -> GroupKey { try GroupKey(groupID: group, epoch: s.epoch, key: s.key) }

    static func note(_ s: SyncGroupState, _ removed: [String], _ signer: DeviceIdentity) throws -> [UInt8] {
        try RotationNote.make(try gk(s), removed: removed, signer: signer)
    }

    static func note(_ s: SyncGroupState, _ removed: [String], _ signer: String = "A") throws -> [UInt8] {
        try note(s, removed, try KeyringTests.identity(signer))
    }

    static func kinds(_ issues: [SyncIssue]) -> [String] { issues.map(\.kind) }

    // MARK: reports of apply

    func test_apply_reports_a_refused_record_naming_this_device() throws {
        let removedC = Self.applied(try Self.state(), [try Self.record("B", "C")])
        let result = RemovalRecords.apply(removedC, incoming: [try Self.record("C", "A")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new, []); XCTAssertEqual(result.state, removedC)
        XCTAssertEqual(result.issues, [SyncIssue("removal-refused", KeyringTests.C)])
    }

    func test_apply_with_a_held_bound_note_refuses_the_lost_devices_mirror() throws {
        var s = Self.applied(try Self.state(), [try Self.record("A", "B")])
        s.rotationNote = try Self.note(s, [KeyringTests.B])
        s.noteBound = true
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "A")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new, []); XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), [KeyringTests.B])
        XCTAssertEqual(result.issues, [SyncIssue("removal-refused", KeyringTests.B)])
    }

    func test_apply_ignores_a_note_not_bound_to_its_epoch() throws {
        var s = Self.applied(try Self.state(), [try Self.record("A", "B")])
        s.rotationNote = try Self.note(s, [KeyringTests.B])
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "A")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new.map(\.deviceID), [KeyringTests.A])
        XCTAssertEqual(result.issues, [SyncIssue("removal-conflict", [KeyringTests.A, KeyringTests.B].sorted().joined(separator: ": "))])
    }

    func test_apply_ignores_a_note_that_lists_this_device() throws {
        let s = Self.applied(try Self.state(), [try Self.record("B", "C")])
        let note = try RotationNote.verify(try Self.note(s, [KeyringTests.A, KeyringTests.B], "C"), try Self.gk(s))
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "dev-y")], selfID: KeyringTests.A, note: note,
                                          members: [KeyringTests.C])
        XCTAssertEqual(result.voided, []); XCTAssertFalse(result.bound)
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), [KeyringTests.C, "dev-y"])  // nothing refused
        var bound = s
        bound.rotationNote = note.raw
        bound.noteBound = true
        XCTAssertEqual(RemovalRecords.apply(bound, incoming: [try Self.record("C", "dev-y")], selfID: KeyringTests.A).issues, [])
        XCTAssertEqual(RemovalRecords.apply(bound, incoming: [], selfID: KeyringTests.A).state, bound)
    }

    func test_apply_voids_only_with_the_note_of_the_epoch_being_adopted() throws {
        let base = try Self.state { $0.lanPeers = [try! Self.lanPeer(KeyringTests.C, "C")] }
        let early = Self.applied(base, [try Self.record("B", "C"), try Self.record("A", "dev-x")])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(early), [KeyringTests.C, "dev-x"])
        XCTAssertEqual(early.lanPeers.map(\.revoked), [true])
        let note = try RotationNote.verify(try Self.note(early, [KeyringTests.B]), try Self.gk(early))
        let result = RemovalRecords.apply(early, incoming: [], selfID: KeyringTests.A, note: note,
                                          members: [KeyringTests.A, KeyringTests.C])
        XCTAssertTrue(result.bound)
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), ["dev-x"])  // only the overridden record goes
        XCTAssertEqual(result.voided.map(\.deviceID), [KeyringTests.C])
        XCTAssertEqual(result.issues, [SyncIssue("removal-voided", "\(KeyringTests.B): \(KeyringTests.C)")])
        XCTAssertEqual(result.state.lanPeers.map(\.revoked), [false])  // C is a member again
        var bound = result.state
        bound.rotationNote = note.raw
        bound.noteBound = true
        XCTAssertEqual(RemovalRecords.apply(bound, incoming: [try Self.record("B", "C")], selfID: KeyringTests.A).new, [])
        XCTAssertEqual(RemovalRecords.apply(early, incoming: [], selfID: KeyringTests.A, note: note,
                                            members: [KeyringTests.A]).voided, [])  // C not kept in
        // A held note, bound or not, never voids: only the call that takes the key with the note does.
        for isBound in [false, true] {
            var held = early
            held.rotationNote = note.raw
            held.noteBound = isBound
            XCTAssertEqual(RemovalRecords.apply(held, incoming: [], selfID: KeyringTests.A).voided, [])
        }
    }

    func test_apply_reports_records_over_quota() throws {
        let raws = try (0..<(RemovalRecords.maxPerSigner + 2)).map { try Self.record("B", String(format: "dev-%03d", $0)) }
        let result = RemovalRecords.apply(try Self.state(), incoming: raws, selfID: KeyringTests.A)
        XCTAssertEqual(result.new.count, RemovalRecords.maxPerSigner)
        XCTAssertEqual(Self.kinds(result.issues), ["removal-records-full", "removal-records-full"])
        XCTAssertTrue(result.issues.allSatisfy { $0.detail.hasPrefix(KeyringTests.B + ": ") })
    }

    // MARK: round 5: the note is signed; it has authority only from a trusted signer (re-review R4-I1)

    /// `apply` taking the key with `noteRaw` (listing B), the new key file keeping A, C and dev-v.
    static func voids(_ s: SyncGroupState, _ noteRaw: [UInt8], _ incoming: [[UInt8]] = []) throws -> RemovalRecords.Applied {
        let note = try RotationNote.verify(noteRaw, try gk(s))
        return RemovalRecords.apply(s, incoming: incoming, selfID: KeyringTests.A, note: note,
                                    members: [KeyringTests.A, KeyringTests.C, "dev-v"])
    }

    static func lostBRemovedDevV() throws -> SyncGroupState {
        let s = applied(try state(), [try record("B", "dev-v")])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(s), ["dev-v"])
        return s
    }

    func test_a_note_from_a_trusted_signer_has_authority() throws {
        let s = try Self.lostBRemovedDevV()
        for signer in ["A", "C"] {  // this device's own rotation; a pinned, confirmed member's
            let raw = try Self.note(s, [KeyringTests.B], signer)
            XCTAssertTrue(RemovalRecords.noteAuthority(s, try RotationNote.verify(raw, try Self.gk(s))), signer)
            let result = try Self.voids(s, raw)
            XCTAssertTrue(result.bound, signer); XCTAssertEqual(result.voided.map(\.deviceID), ["dev-v"], signer)
            let again = RemovalRecords.apply(result.state, incoming: [try Self.record("B", "dev-y")], selfID: KeyringTests.A,
                                             note: try RotationNote.verify(raw, try Self.gk(s)), members: [KeyringTests.A])
            XCTAssertEqual(again.new, [], signer)  // and B's records are refused
        }
    }

    func test_a_note_from_an_untrusted_signer_has_no_authority() throws {
        let s = try Self.lostBRemovedDevV()
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        let impostor = try DeviceIdentity(deviceID: KeyringTests.C, signingPrivate: stranger.signingPrivateKey,
                                          exchangePrivate: stranger.exchangePrivateKey)  // C's id, another key
        var unconfirmed = s
        unconfirmed.unackedMembers = [KeyringTests.C]
        var noMembers = s
        noMembers.membersEpoch = 0
        noMembers.members = []
        let cases: [(String, SyncGroupState, [UInt8])] = [
            ("unknown signer", s, try Self.note(s, [KeyringTests.B], stranger)),
            ("bad signature", s, try Self.note(s, [KeyringTests.B], impostor)),
            ("unconfirmed member", unconfirmed, try Self.note(s, [KeyringTests.B], "C")),
            ("no members recorded", noMembers, try Self.note(s, [KeyringTests.B], "C")),
        ]
        for (name, st, raw) in cases {
            XCTAssertFalse(RemovalRecords.noteAuthority(st, try RotationNote.verify(raw, try Self.gk(st))), name)
            let result = try Self.voids(st, raw, [try Self.record("B", "dev-y")])
            XCTAssertFalse(result.bound, name); XCTAssertEqual(result.voided, [], name)
            XCTAssertFalse(Self.kinds(result.issues).contains("removal-voided"), name)
            if name != "no members recorded" {  // (there B is no trusted signer either)
                XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), ["dev-v", "dev-y"], name)  // not refused
            }
        }
    }

    /// The reviewer's V1 at the record level: A removed C (plain); C mints the next key with a note listing B. A's
    /// removal of C was accepted before the key: the note has no authority, nothing is voided.
    func test_a_note_from_a_removed_signer_has_no_authority() throws {
        let s = Self.applied(try Self.state(), [try Self.record("A", "C"), try Self.record("B", "dev-v")])
        let note = try RotationNote.verify(try Self.note(s, [KeyringTests.B], "C"), try Self.gk(s))
        XCTAssertFalse(RemovalRecords.noteAuthority(s, note))
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "dev-y")], selfID: KeyringTests.A, note: note,
                                          members: [KeyringTests.A, KeyringTests.C, "dev-v"])
        XCTAssertFalse(result.bound); XCTAssertEqual(result.voided, [])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), [KeyringTests.C, "dev-v", "dev-y"])
    }

    func test_a_note_whose_signer_a_record_in_the_same_call_removes_has_no_authority() throws {
        // Simultaneous: which came first is unknown, so the note gets no say (round 2: fail closed).
        let s = try Self.lostBRemovedDevV()
        let raw = try Self.note(s, [KeyringTests.B], "C")
        let aDropsC = try Self.record("A", "C")
        XCTAssertFalse(RemovalRecords.noteAuthority(s, try RotationNote.verify(raw, try Self.gk(s)), incoming: [aDropsC]))
        var result = try Self.voids(s, raw, [aDropsC])
        XCTAssertFalse(result.bound); XCTAssertEqual(result.voided, [])
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(result.state).contains(KeyringTests.C))
        // A record of a signer that is itself removed does not count.
        let gone = Self.applied(s, [try Self.record("A", "B")])
        result = try Self.voids(gone, try Self.note(gone, [KeyringTests.B], "C"), [try Self.record("B", "C")])
        XCTAssertTrue(result.bound)
        XCTAssertFalse(RemovalRecords.removedDeviceIDs(result.state).contains(KeyringTests.C))
    }

    func test_a_note_listing_its_own_signer_or_this_device_has_no_authority() throws {
        let s = try Self.lostBRemovedDevV()
        // A note naming its signer does not verify at all; one naming this device is never used.
        let listsMe = try RotationNote.verify(try Self.note(s, [KeyringTests.A, KeyringTests.B], "C"), try Self.gk(s))
        XCTAssertFalse(RemovalRecords.noteAuthority(s, listsMe))
        XCTAssertThrowsError(try Self.note(s, [KeyringTests.C], "C"))
    }

    func test_a_refused_record_naming_a_member_is_reported_once_per_signer() throws {
        // Re-review R4-M2: a bound note refuses B's records; one naming a current member is no longer silent.
        var s = try Self.state { $0.lanPeers = [try! Self.lanPeer("dev-w", "C")] }
        s.rotationNote = try Self.note(s, [KeyringTests.B])
        s.noteBound = true
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "C"), try Self.record("B", "dev-w"),
                                                        try Self.record("B", "dev-nobody")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new, [])
        // Re-review R5-M2: B is refused only because the note lists it, so it gets its own text.
        XCTAssertEqual(result.issues, [SyncIssue("removal-refused-note", KeyringTests.B)])
        // A signer a kept record removes is a removed device (listed in the note or not).
        let gone = Self.applied(try Self.state { $0.lanPeers = [try! Self.lanPeer("dev-w", "C")] },
                                [try Self.record("C", "B")])
        var listed = gone
        listed.rotationNote = try Self.note(gone, [KeyringTests.B])
        listed.noteBound = true
        for st in [gone, listed] {
            let r = RemovalRecords.apply(st, incoming: [try Self.record("B", "dev-w"), try Self.record("B", "A")],
                                         selfID: KeyringTests.A)
            XCTAssertEqual(r.issues, [SyncIssue("removal-refused", KeyringTests.B),
                                      SyncIssue("removal-refused-member", KeyringTests.B)])
        }
    }

    // MARK: round 6: a bound note loses its authority once its signer is removed (re-review R5-M1)

    /// This device A holding a bound note of its epoch, signed by `signer`, listing `removed`.
    static func boundBy(_ signer: String, _ removed: [String]) throws -> SyncGroupState {
        var s = try state()
        s.rotationNote = try note(s, removed.map(id), signer)
        s.noteBound = true
        return s
    }

    /// B suppressed "C removes B" and minted the key with a note listing C, which A bound. C republishes its record:
    /// A accepts it (C is listed, but pinned and confirmed), drops the binding for good, reports it once, and accepts
    /// C's other records from then on.
    func test_a_bound_note_loses_its_authority_when_a_trusted_record_names_its_signer() throws {
        let s = try Self.boundBy("B", ["C"])
        let refused = RemovalRecords.apply(s, incoming: [try Self.record("C", "dev-v")], selfID: KeyringTests.A)
        XCTAssertEqual(refused.new, []); XCTAssertFalse(refused.dropped); XCTAssertTrue(refused.state.noteBound)
        let result = RemovalRecords.apply(s, incoming: [try Self.record("C", "B")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new.map(\.deviceID), [KeyringTests.B]); XCTAssertFalse(result.bound)
        XCTAssertTrue(result.dropped)
        XCTAssertFalse(result.state.noteBound)
        XCTAssertEqual(result.state.rotationNote, s.rotationNote, "the note still gates the handover")
        XCTAssertTrue(result.issues.contains(SyncIssue("removal-note-dropped", KeyringTests.B)), "\(result.issues)")
        XCTAssertNil(RemovalRecords.boundNote(result.state))
        XCTAssertNotNil(RemovalRecords.heldNote(result.state))
        let again = RemovalRecords.apply(result.state, incoming: [try Self.record("C", "B"), try Self.record("C", "dev-v")],
                                         selfID: KeyringTests.A)
        XCTAssertEqual(again.new.map(\.deviceID), ["dev-v"], "refused before, accepted now")
        XCTAssertFalse(again.dropped)
        XCTAssertFalse(Self.kinds(again.issues).contains("removal-note-dropped"), "reported once")
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(again.state), [KeyringTests.B, "dev-v"])
    }

    func test_a_dropped_binding_is_saved_even_when_nothing_is_accepted() throws {
        // C's record naming B is over C's quota, so it is not kept; the binding still goes.
        var s = try Self.boundBy("B", ["C"])
        s.removals = try (0..<RemovalRecords.maxPerSigner).map {
            Base64.encode(try Self.record("C", String(format: "old-%02d", $0)))
        }
        let result = RemovalRecords.apply(s, incoming: [try Self.record("C", "B")], selfID: KeyringTests.A)
        XCTAssertEqual(result.new, []); XCTAssertTrue(result.dropped); XCTAssertFalse(result.state.noteBound)
        XCTAssertTrue(result.issues.contains(SyncIssue("removal-note-dropped", KeyringTests.B)), "\(result.issues)")
    }

    func test_only_a_trusted_record_naming_the_signer_drops_the_binding() throws {
        let stranger = try DeviceIdentity.generate(random: DetRand("stranger"))
        let impostor = try DeviceIdentity(deviceID: KeyringTests.C, signingPrivate: stranger.signingPrivateKey,
                                          exchangePrivate: stranger.exchangePrivateKey)  // C's id, another key
        let s = try Self.boundBy("B", ["C"])
        let cases: [(String, [UInt8])] = [
            ("unknown signer", try RemovalRecords.make(identity: stranger, kind: "drop", groupID: Self.group,
                                                       deviceID: KeyringTests.B, epoch: 1, issuedAt: RemovalRecordsTests.t)),
            ("bad signature", try RemovalRecords.make(identity: impostor, kind: "drop", groupID: Self.group,
                                                      deviceID: KeyringTests.B, epoch: 1, issuedAt: RemovalRecordsTests.t)),
            ("names another device", try Self.record("C", "dev-v")),
        ]
        for (name, raw) in cases {
            let result = RemovalRecords.apply(s, incoming: [raw], selfID: KeyringTests.A)
            XCTAssertTrue(result.state.noteBound, name); XCTAssertFalse(result.dropped, name)
            XCTAssertFalse(Self.kinds(result.issues).contains("removal-note-dropped"), name)
        }
        // A device a kept record removes is no trusted signer: the lost device cannot drop its remover's note.
        let lost = Self.applied(try Self.boundBy("A", ["B"]), [try Self.record("A", "B")])
        XCTAssertTrue(lost.noteBound)
        let retaliation = RemovalRecords.apply(lost, incoming: [try Self.record("B", "A")], selfID: KeyringTests.A)
        XCTAssertTrue(retaliation.state.noteBound); XCTAssertEqual(retaliation.new, [])
        XCTAssertEqual(retaliation.issues, [SyncIssue("removal-refused", KeyringTests.B)])
        // Another device's rotation, B removed by C's record on this device.
        let onC = Self.applied(try Self.boundBy("C", ["B"]), [try Self.record("C", "B")])
        let third = RemovalRecords.apply(onC, incoming: [try Self.record("B", "C")], selfID: KeyringTests.A)
        XCTAssertTrue(third.state.noteBound)
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(third.state), [KeyringTests.B])
    }

    // MARK: round 7: listed devices outside the key file, notes listing a kept member (re-review R6-M1)

    func test_ring_members_are_the_stored_key_file_of_that_epoch() throws {
        let s = try Self.state()
        XCTAssertEqual(RemovalRecords.ringMembers(s, epoch: 1), Set(["A", "B", "C"].map(Self.id)))
        XCTAssertEqual(RemovalRecords.ringMembers(s, epoch: 2), [])
        var other = s; other.groupID = "another-group"
        XCTAssertEqual(RemovalRecords.ringMembers(other, epoch: 1), [])
        var none = s; none.keyring = nil
        XCTAssertEqual(RemovalRecords.ringMembers(none, epoch: 1), [])
        var bad = s; bad.keyring = Array("not json".utf8)
        XCTAssertEqual(RemovalRecords.ringMembers(bad, epoch: 1), [])
    }

    /// Desktop `test_a_listed_device_outside_the_key_file_cannot_end_a_binding` (rule 1): a lost Wi-Fi-only device L
    /// (still a trusted Wi-Fi peer here, its removal record suppressed) cannot end the binding of C's genuine note
    /// listing it; a listed member of the note's key file still can.
    func test_a_listed_device_outside_the_key_file_cannot_end_a_binding() throws {
        let lost = try DeviceIdentity.generate(random: DetRand("lost"))
        var s = try Self.state {
            $0.lanPeers = [LanPeer(deviceID: lost.deviceID, groupID: Self.group, name: lost.deviceID,
                                   signingPublic: lost.signingPublicKey, exchangePublic: lost.exchangePublicKey)]
        }
        s.rotationNote = try Self.note(s, [lost.deviceID], "C")
        s.noteBound = true
        XCTAssertNotNil(RemovalRecords.trustedSigners(s)[lost.deviceID])
        let retaliation = try RemovalRecords.make(identity: lost, kind: "drop", groupID: Self.group,
                                                  deviceID: KeyringTests.C, epoch: 1, issuedAt: RemovalRecordsTests.t)
        let result = RemovalRecords.apply(s, incoming: [retaliation], selfID: KeyringTests.A)
        XCTAssertTrue(result.state.noteBound); XCTAssertEqual(result.new, []); XCTAssertFalse(result.dropped)
        XCTAssertEqual(result.issues, [SyncIssue("removal-refused-note", lost.deviceID)])
        var listed = s
        listed.rotationNote = try Self.note(s, [KeyringTests.B], "C")
        let ended = RemovalRecords.apply(listed, incoming: [try Self.record("B", "C")], selfID: KeyringTests.A)
        XCTAssertFalse(ended.state.noteBound)  // B is in the key file of epoch 1
        XCTAssertTrue(ended.issues.contains(SyncIssue("removal-note-dropped", KeyringTests.C)), "\(ended.issues)")
    }

    /// Desktop `test_a_note_listing_a_member_of_its_key_file_has_no_authority` (rule 2): a genuine rotation never
    /// lists a device its new key file keeps.
    func test_a_note_listing_a_member_of_its_key_file_has_no_authority() throws {
        let s = try Self.lostBRemovedDevV()
        let note = try RotationNote.verify(try Self.note(s, [KeyringTests.B], "C"), try Self.gk(s))
        XCTAssertFalse(RemovalRecords.noteAuthority(s, note, members: [KeyringTests.A, KeyringTests.B, KeyringTests.C]))
        XCTAssertTrue(RemovalRecords.noteAuthority(s, note, members: [KeyringTests.A, KeyringTests.C]))
        XCTAssertTrue(RemovalRecords.noteAuthority(s, note), "no key file (a Wi-Fi-only group): nothing to compare")
        let result = RemovalRecords.apply(s, incoming: [try Self.record("B", "dev-y")], selfID: KeyringTests.A, note: note,
                                          members: [KeyringTests.A, KeyringTests.B, KeyringTests.C, "dev-v"])
        XCTAssertFalse(result.bound); XCTAssertEqual(result.voided, [])
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(result.state), ["dev-v", "dev-y"])  // B's record not refused
    }
}
