import XCTest
import Foundation
@testable import LGKCore

/// Plain removal of a folder member (`FolderSync.dropMembers`, desktop `drop_folder_members`): no key change, a
/// removal record, no false warnings. Mirrors `tests/test_sync_drop_folder.py`; the group is `GroupCreateTests.Trio`
/// (A made it, B and C joined, A confirmed both).
final class DropFolderTests: XCTestCase {
    typealias G = GroupCreateTests
    static let now = GroupCreateTests.now

    func reason(_ f: () throws -> Any) -> String? {
        do { _ = try f(); return nil } catch let e as FolderSyncError { return e.reason } catch let e as KeyringError {
            return e.reason
        } catch { return "other: \(error)" }
    }

    static func kinds(_ report: RunReport) -> [String] { report.issues.map(\.kind) }
    static func pairs(_ report: RunReport) -> [SyncIssue] { report.issues }

    static func drop(_ t: G.Trio, _ ids: [String], at offset: Int64 = 20) throws -> RunReport {
        try t.fsA.dropMembers(store: t.a, remove: ids, random: DetRand("drop"), clock: FixedClock(now: now + offset))
    }

    static func run(_ fs: FolderSync, _ store: MemoryStore, _ label: String, at offset: Int64 = 40) -> RunReport {
        fs.runOnce(store: store, random: DetRand(label), clock: FixedClock(now: now + offset))
    }

    static func ring(_ t: G.Trio) throws -> JSONValue {
        try Keyring.parse(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20))
    }

    static func members(_ t: G.Trio) throws -> Set<String> { FolderSync.memberIDs(try ring(t)) }

    static func recordOf(_ store: MemoryStore, _ deviceID: String, kind: String = "drop", at time: Int64 = now) throws -> [UInt8] {
        let st = store.snapshot.sync!
        return try RemovalRecords.make(identity: st.identity, kind: kind, groupID: st.groupID, deviceID: deviceID,
                                       epoch: st.epoch, issuedAt: time)
    }

    static func decoded(_ removals: [String]) throws -> [RemovalRecord] {
        try removals.map { try RemovalRecords.parse(try Base64.decodeStrict($0)) }
    }

    /// The keyring without `ids`, written by A straight to the folder with no record (a stop before the record).
    static func dropWithoutRecord(_ t: G.Trio, _ ids: [String]) throws {
        let st = t.a.snapshot.sync!
        let dropped = try Keyring.dropMembers(try ring(t), trusted: try st.groupKey(), identity: st.identity, remove: ids)
        try t.folder.writeAtomic(FolderLayout.keyringPath, try CanonicalJSON.encode(dropped, dialect: .utf8))
    }

    // MARK: tests

    func test_drop_keeps_password_and_epoch() throws {
        let t = try G.Trio()
        let before = t.a.snapshot.sync!, cID = t.cID
        _ = try Self.drop(t, [cID])
        let after = t.a.snapshot.sync!
        XCTAssertEqual(after.epoch, before.epoch); XCTAssertEqual(after.key, before.key)
        XCTAssertEqual(Keyring.int(Keyring.obj(try Self.ring(t))["epoch"]), before.epoch)
        XCTAssertFalse(try Self.members(t).contains(cID))
        XCTAssertFalse(t.folder.exists(FolderLayout.deviceFile(cID)!))
        XCTAssertFalse(after.members.contains(cID))
        // A new device still joins with the old sync password.
        let d = MemoryStore(), fsD = try FolderSync(access: t.folder, installID: "d-install")
        _ = try fsD.join(store: d, deviceName: "PC D", random: DetRand("d"), clock: FixedClock(now: Self.now + 30),
                         passwordKey: G.cheapKey(G.password))
        XCTAssertEqual(d.snapshot.sync?.epoch, before.epoch)
        XCTAssertTrue(try Self.members(t).contains(d.snapshot.sync!.deviceID))
    }

    func test_drop_other_device_sees_no_member_dropped() throws {
        let t = try G.Trio()
        let cID = t.cID
        _ = try Self.drop(t, [cID])
        let report = Self.run(t.fsB, t.b, "b1")
        XCTAssertFalse(Self.kinds(report).contains("member-dropped"), "\(report.issues)")
        XCTAssertFalse(t.b.snapshot.sync!.members.contains(cID))
        XCTAssertFalse(t.b.snapshot.sync!.unackedMembers.contains(cID))
        XCTAssertEqual(try Self.decoded(t.b.snapshot.sync!.removals).first?.deviceID, cID)
        XCTAssertFalse(Self.kinds(Self.run(t.fsB, t.b, "b2", at: 50)).contains("member-dropped"))  // and not later either
        XCTAssertFalse(Self.kinds(Self.run(t.fsA, t.a, "a2", at: 50)).contains("member-dropped"))
    }

    func test_drop_without_record_still_warns() throws {
        let t = try G.Trio()
        _ = Self.run(t.fsB, t.b, "b0", at: 5)  // B accepts the final keyring, as every device does in the desktop fixture
        let cID = t.cID
        try Self.dropWithoutRecord(t, [cID])
        let first = Self.run(t.fsB, t.b, "b1")
        XCTAssertTrue(Self.pairs(first).contains(SyncIssue("member-dropped", cID)), "\(first.issues)")
        XCTAssertTrue(Self.pairs(Self.run(t.fsB, t.b, "b2", at: 50)).contains(SyncIssue("member-dropped", cID)))
    }

    func test_dropped_device_reports_removed_by_device_and_is_not_erased() throws {
        let t = try G.Trio()
        let cID = t.cID, aID = t.aID
        _ = Self.run(t.fsC, t.c, "c0", at: 10)
        let recordsBefore = t.c.snapshot.records
        _ = try Self.drop(t, [cID])
        XCTAssertFalse(t.folder.exists(FolderLayout.deviceFile(cID)!))
        let report = Self.run(t.fsC, t.c, "c1")
        XCTAssertTrue(Self.pairs(report).contains(SyncIssue(RemovalRecords.issueKind, aID)), "\(report.issues)")
        XCTAssertFalse(Self.kinds(report).contains("member-dropped"))
        XCTAssertFalse(t.folder.exists(FolderLayout.deviceFile(cID)!), "wrote no device file")
        XCTAssertFalse(t.folder.exists(FolderLayout.signatureFile(cID)!))
        XCTAssertFalse(t.folder.exists(RemovalNotice.path(cID)!), "a plain removal writes no notice")
        XCTAssertEqual(t.c.snapshot.records, recordsBefore, "its vault is kept")
        XCTAssertEqual(RemovalRecords.removedBy(t.c.snapshot.sync!), aID)
        XCTAssertTrue(Self.pairs(Self.run(t.fsC, t.c, "c2", at: 50)).contains(SyncIssue(RemovalRecords.issueKind, aID)),
                      "stays stopped")
    }

    func test_drop_several_members_one_record_each() throws {
        let t = try G.Trio()
        let ids = [t.bID, t.cID].sorted(), aID = t.aID
        _ = try Self.drop(t, ids)
        let names = try t.folder.list(RemovalNotice.removedDir).filter { !$0.hasPrefix(".") }.sorted()
        XCTAssertEqual(names, ids.map { "\($0)\(RemovalRecords.suffix)" }.sorted())
        let a = t.a.snapshot.sync!
        for id in ids {
            let rec = try RemovalRecords.verify(try t.folder.read(RemovalRecords.path(id)!, limit: 8192), groupID: a.groupID,
                                                signers: RemovalRecords.trustedSigners(a))
            XCTAssertEqual(rec.kind, "drop"); XCTAssertEqual(rec.deviceID, id)
            XCTAssertEqual(rec.signer, aID); XCTAssertEqual(rec.epoch, a.epoch)
        }
        XCTAssertEqual(try Self.members(t), [aID])
        XCTAssertEqual(a.removals.count, 2)
        XCTAssertEqual(Set(a.members), [aID])
    }

    func test_drop_refuses_self_and_unknown() throws {
        let t = try G.Trio()
        let aID = t.aID
        let commits = t.a.commits
        XCTAssertEqual(reason { try Self.drop(t, [aID]) }, "cannot-remove-self")
        XCTAssertEqual(reason { try Self.drop(t, ["nobody-here"]) }, "not-member")
        XCTAssertEqual(reason { try Self.drop(t, ["not an id"]) }, "not-member")
        XCTAssertEqual(reason { try Self.drop(t, []) }, "not-member")
        XCTAssertFalse(t.folder.exists(RemovalNotice.removedDir))
        XCTAssertEqual(t.a.commits, commits, "a refusal changes nothing")
    }

    func test_lost_rotation_writes_v1_notice_and_lost_record() throws {
        let t = try G.Trio()
        let cID = t.cID, aID = t.aID
        _ = try t.fsA.rotate(store: t.a, newPassword: G.newPassword, remove: [cID], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: G.cheapKDF)
        XCTAssertTrue(t.folder.exists(RemovalNotice.path(cID)!))
        let raw = try t.folder.read(RemovalRecords.path(cID)!, limit: 8192)
        let a = t.a.snapshot.sync!
        let rec = try RemovalRecords.verify(raw, groupID: a.groupID, signers: RemovalRecords.trustedSigners(a))
        XCTAssertEqual(rec.kind, "lost"); XCTAssertEqual(rec.epoch, a.epoch); XCTAssertEqual(rec.epoch, 2)
        XCTAssertEqual(rec.signer, aID)
        XCTAssertEqual(a.removals, [Base64.encode(raw)])
        XCTAssertEqual(Self.kinds(Self.run(t.fsC, t.c, "c1")), ["rejoin-required", "removal-notice"])  // today's notice still works
        let report = Self.run(t.fsB, t.b, "b1")
        XCTAssertFalse(Self.kinds(report).contains("member-dropped"), "\(report.issues)")
        XCTAssertEqual(t.b.snapshot.sync!.removals.count, 1)
    }

    func test_join_with_password_after_drop_uses_new_id() throws {
        let t = try G.Trio()
        let old = t.cID
        _ = try Self.drop(t, [old])
        _ = Self.run(t.fsC, t.c, "c1")
        _ = try t.fsC.join(store: t.c, deviceName: "PC C again", random: DetRand("c-again"), clock: FixedClock(now: Self.now + 50),
                           passwordKey: G.cheapKey(G.password))
        let now = t.c.snapshot.sync!.deviceID
        XCTAssertNotEqual(now, old)
        XCTAssertTrue(try Self.members(t).contains(now))
        XCTAssertFalse(Self.kinds(Self.run(t.fsC, t.c, "c2", at: 60)).contains(RemovalRecords.issueKind))
    }

    func test_kept_id_with_a_record_in_the_folder_joins_under_a_new_id() throws {
        let t = try G.Trio()
        let old = t.cID
        let snap = t.c.snapshot
        try t.c.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: nil,
                                   keptIdentity: .set(KeptIdentity(leaving: snap.sync!))))
        XCTAssertNotNil(t.c.snapshot.keptIdentity)
        // The keyring still lists the kept id; only the record in removed/ says it was removed.
        try t.folder.writeAtomic(RemovalRecords.path(old)!, try Self.recordOf(t.a, old))
        XCTAssertTrue(try Self.members(t).contains(old))
        _ = try t.fsC.join(store: t.c, deviceName: "PC C again", random: DetRand("c-again"), clock: FixedClock(now: Self.now + 50),
                           passwordKey: G.cheapKey(G.password))
        XCTAssertNotEqual(t.c.snapshot.sync!.deviceID, old)
    }

    /// A device that accepted a record (e.g. over Wi-Fi) before its cloud client downloaded the rewritten key file: the
    /// stale key file still lists the removed id, which is neither added (unconfirmed) nor dropped.
    func test_record_learned_before_the_key_file_is_not_member_added() throws {
        let t = try G.Trio()
        let cID = t.cID
        let raw = try Self.recordOf(t.a, cID)
        let snap = t.b.snapshot
        let applied = RemovalRecords.apply(snap.sync!, incoming: [raw], selfID: snap.sync!.deviceID)
        let st = applied.state
        XCTAssertFalse(applied.new.isEmpty)
        try t.b.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: st))
        XCTAssertTrue(try Self.members(t).contains(cID), "key file not rewritten yet")
        let report = Self.run(t.fsB, t.b, "b1")
        XCTAssertFalse(Self.kinds(report).contains("member-dropped"), "\(report.issues)")
        XCTAssertFalse(t.b.snapshot.sync!.members.contains(cID))
        XCTAssertFalse(t.b.snapshot.sync!.unackedMembers.contains(cID))
        // Now the rewritten key file arrives: still no warning.
        try Self.dropWithoutRecord(t, [cID])
        XCTAssertFalse(Self.kinds(Self.run(t.fsB, t.b, "b2", at: 50)).contains("member-dropped"))
    }

    func test_unacked_members_skips_removed_ids() throws {
        let t = try G.Trio()
        let aID = t.aID, bID = t.bID, cID = t.cID
        var st = t.b.snapshot.sync!
        st.members = st.members.filter { $0 != cID }
        st = RemovalRecords.apply(st, incoming: [try Self.recordOf(t.a, cID)], selfID: st.deviceID).state
        XCTAssertEqual(FolderSync.unackedMembers(st, current: [aID, bID, cID]), [])
    }

    /// A removes B and B removes A (both offline): every other device keeps both records (both are out) and reports
    /// the conflict once, whatever the file names or `issued_at` (fix wave R4, re-review N1).
    func test_mutual_folder_records_resolve_the_same_way_everywhere() throws {
        let t = try G.Trio()
        let aID = t.aID, bID = t.bID
        try t.folder.writeAtomic(RemovalRecords.path(aID)!, try Self.recordOf(t.b, aID, at: Self.now + 5))
        try t.folder.writeAtomic(RemovalRecords.path(bID)!, try Self.recordOf(t.a, bID, at: Self.now))
        let report = Self.run(t.fsC, t.c, "c1")
        let kept = try Self.decoded(t.c.snapshot.sync!.removals)
        XCTAssertEqual(Set(kept.map(\.deviceID)), [aID, bID])
        XCTAssertEqual(report.issues.filter { $0.kind == "removal-conflict" },
                       [SyncIssue("removal-conflict", [aID, bID].sorted().joined(separator: ": "))])
        XCTAssertFalse(Self.kinds(Self.run(t.fsC, t.c, "c2", at: 45)).contains("removal-conflict"))  // once
    }

    /// Oversized, unparsable, misnamed or unsafe record files are skipped and counted (`removal-records-unreadable`,
    /// fix wave R4); a valid record still counts.
    func test_folder_records_are_bounded() throws {
        let t = try G.Trio()
        let dir = RemovalNotice.removedDir
        let cID = t.cID
        try t.folder.writeAtomic("\(dir)/zz-big\(RemovalRecords.suffix)", [UInt8](repeating: 0x78, count: RemovalRecords.maxRecordBytes + 1))
        var got = t.fsB.readRemovalRecords()
        XCTAssertEqual(got.records, []); XCTAssertEqual(got.unreadable, 1)
        for i in 0..<70 { try t.folder.writeAtomic(String(format: "\(dir)/n%03d\(RemovalRecords.suffix)", i), Array("{}".utf8)) }
        let good = try Self.recordOf(t.a, cID)
        try t.folder.writeAtomic("\(dir)/other-name\(RemovalRecords.suffix)", good)  // names C, not "other-name"
        try t.folder.writeAtomic(RemovalRecords.path(cID)!, good)
        got = t.fsB.readRemovalRecords()
        XCTAssertEqual(got.records, [good]); XCTAssertEqual(got.unreadable, 72)
        let report = Self.run(t.fsB, t.b, "b1")
        XCTAssertFalse(Self.kinds(report).contains(RemovalRecords.issueKind))
        XCTAssertTrue(report.issues.contains(SyncIssue("removal-records-unreadable", "72 file(s)")), "\(report.issues)")
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(t.b.snapshot.sync!).contains(cID))
    }

    /// A stop between the record and the keyring write, or a record deleted from the folder: the remover's next run
    /// writes its record back and the other devices then stop warning.
    func test_keyring_rewritten_without_record_is_repaired_by_the_remover() throws {
        let t = try G.Trio()
        _ = Self.run(t.fsB, t.b, "b0", at: 5)  // B accepts the final keyring, as every device does in the desktop fixture
        let cID = t.cID
        _ = try Self.drop(t, [cID])
        let path = RemovalRecords.path(cID)!
        let expected = try t.folder.read(path, limit: 8192)
        try t.folder.remove(path)
        XCTAssertTrue(Self.pairs(Self.run(t.fsB, t.b, "b1")).contains(SyncIssue("member-dropped", cID)),
                      "what a lost record looks like")
        _ = Self.run(t.fsA, t.a, "a1", at: 45)
        XCTAssertEqual(try t.folder.read(path, limit: 8192), expected)
        XCTAssertFalse(Self.kinds(Self.run(t.fsB, t.b, "b2", at: 50)).contains("member-dropped"))
        XCTAssertFalse(t.b.snapshot.sync!.members.contains(cID))
    }

    func test_record_write_failure_leaves_the_keyring_alone() throws {
        let t = try G.Trio()
        let cID = t.cID
        let before = try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20)
        let failing = try FolderSync(access: NoRecordWrites(t.folder), installID: "a-install")
        XCTAssertEqual(reason { try failing.dropMembers(store: t.a, remove: [cID], random: DetRand("drop"),
                                                        clock: FixedClock(now: Self.now + 20)) }, "write-failed")
        XCTAssertEqual(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20), before)
        XCTAssertEqual(t.a.snapshot.sync!.removals, [])
        XCTAssertTrue(t.a.snapshot.sync!.members.contains(cID))
        XCTAssertTrue(t.folder.exists(FolderLayout.deviceFile(cID)!))
    }

    /// The folder's key file is the direct predecessor of the held key (cloud lag): the run writes and merges nothing
    /// and waits (fix wave R5) for the cloud client; after `cloudLagGraceSeconds` it restores the held file as for any
    /// rollback (`keyring-restored`).
    func test_cloud_lag_writes_nothing_then_restores_after_the_grace_period() throws {
        let t = try G.Trio()
        let aID = t.aID, cID = t.cID
        let ring1 = try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20)
        _ = try t.fsB.rotate(store: t.b, newPassword: G.newPassword, remove: [], keep: [aID, cID], random: DetRand("rb"),
                             clock: FixedClock(now: Self.now + 10), derive: G.cheapKDF)
        _ = Self.run(t.fsA, t.a, "a1", at: 15)
        XCTAssertEqual(t.a.snapshot.sync?.epoch, 2)
        let ring2 = try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20)
        // The cloud client hands A the old key file back.
        try t.folder.writeAtomic(FolderLayout.keyringPath, ring1)
        let report = Self.run(t.fsA, t.a, "a2", at: 20)
        XCTAssertEqual(report.issues, [], "a wait, not a warning")
        XCTAssertFalse(report.wrote)
        XCTAssertEqual(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20), ring1, "nothing is written back")
        XCTAssertEqual(t.a.snapshot.sync?.cloudLagSince, Self.now + 20)
        XCTAssertEqual(t.a.snapshot.sync?.epoch, 2)
        _ = Self.run(t.fsA, t.a, "a3", at: 20 + FolderSync.cloudLagGraceSeconds - 1)
        XCTAssertEqual(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20), ring1)
        XCTAssertEqual(t.a.snapshot.sync?.cloudLagSince, Self.now + 20)
        let late = Self.run(t.fsA, t.a, "a4", at: 21 + FolderSync.cloudLagGraceSeconds)
        XCTAssertEqual(Self.kinds(late).first, "keyring-restored", "\(late.issues)")
        XCTAssertEqual(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20), ring2, "restored after the wait")
        XCTAssertEqual(t.a.snapshot.sync?.cloudLagSince, 0)
        try t.folder.writeAtomic(FolderLayout.keyringPath, ring1)
        XCTAssertTrue(t.fsA.cloudLag(try Keyring.parse(ring1), t.a.snapshot.sync!, trusted: try t.a.snapshot.sync!.groupKey()))
        XCTAssertFalse(t.fsA.cloudLag(try Keyring.parse(ring2), t.a.snapshot.sync!, trusted: try t.a.snapshot.sync!.groupKey()))
    }

    func test_rotation_removing_a_device_names_it_in_a_kept_record() throws {
        let t = try G.Trio()
        let bID = t.bID
        _ = try t.fsA.rotate(store: t.a, newPassword: G.newPassword, remove: [bID], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: G.cheapKDF)
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(t.a.snapshot.sync!), [bID])
        XCTAssertFalse(t.a.snapshot.sync!.lanPeers.contains { $0.deviceID == bID && !$0.revoked })
    }

    // MARK: round 7 (security re-review R6-M1), desktop tests/test_removal_fixwave_folder.py

    /// The trio after B and C ran once and confirmed the members they saw, as the desktop `_group` (every device
    /// trusts the others' record keys).
    static func confirmedTrio() throws -> G.Trio {
        let t = try G.Trio()
        for (fs, store, label) in [(t.fsB, t.b, "b0"), (t.fsC, t.c, "c0")] {
            _ = run(fs, store, label, at: 5)
            _ = try fs.acknowledgeMembers(store: store, store.snapshot.sync!.unackedMembers)
        }
        return t
    }

    /// `store` with `identity` as an unrevoked Wi-Fi peer (paired only over Wi-Fi, never in the key file).
    static func addWifiOnly(_ store: MemoryStore, _ identity: DeviceIdentity, revoked: Bool = false) {
        var snap = store.snapshot
        snap.sync!.lanPeers.append(LanPeer(deviceID: identity.deviceID, groupID: snap.sync!.groupID, name: "phone",
                                           signingPublic: identity.signingPublicKey,
                                           exchangePublic: identity.exchangePublicKey, revoked: revoked))
        store.snapshot = snap
    }

    /// Desktop `test_a_lost_wifi_only_device_cannot_end_its_removers_binding`: A's genuine lost rotation removes the
    /// Wi-Fi-only phone L (note signed by A listing L). L deletes A's record for it before C reads it, so L is still a
    /// trusted Wi-Fi peer on C, and posts "L removes A". L is not in the key file of the note's epoch: C keeps A's
    /// binding, refuses L's record, A stays in; when A writes its record back L is out.
    func test_a_lost_wifi_only_device_cannot_end_its_removers_binding() throws {
        let t = try Self.confirmedTrio()
        let aID = t.aID
        let lost = try DeviceIdentity.generate(random: DetRand("lost"))
        Self.addWifiOnly(t.a, lost)
        Self.addWifiOnly(t.c, lost)
        _ = try t.fsA.rotate(store: t.a, newPassword: G.newPassword, remove: [lost.deviceID], keep: nil,
                             random: DetRand("ra"), clock: FixedClock(now: Self.now + 20), derive: G.cheapKDF)
        XCTAssertEqual(RemovalRecords.heldNote(t.a.snapshot.sync!)?.removed.contains(lost.deviceID), true)
        try t.folder.remove(RemovalRecords.path(lost.deviceID)!)  // L suppresses A's record
        _ = Self.run(t.fsC, t.c, "c1")
        var c = t.c.snapshot.sync!
        XCTAssertEqual(c.epoch, 2); XCTAssertTrue(c.noteBound)
        XCTAssertNotNil(RemovalRecords.trustedSigners(c)[lost.deviceID])
        let retaliation = try RemovalRecords.make(identity: lost, kind: "drop", groupID: c.groupID, deviceID: aID,
                                                  epoch: 2, issuedAt: Self.now + 30)
        try t.folder.writeAtomic(RemovalRecords.path(aID)!, retaliation)
        let report = Self.run(t.fsC, t.c, "c2", at: 50)
        c = t.c.snapshot.sync!
        XCTAssertTrue(c.noteBound); XCTAssertFalse(RemovalRecords.removedDeviceIDs(c).contains(aID))
        XCTAssertTrue(report.issues.contains(SyncIssue("removal-refused-note", lost.deviceID)), "\(report.issues)")
        _ = Self.run(t.fsA, t.a, "a2", at: 60)  // A writes its record for L back
        _ = Self.run(t.fsC, t.c, "c3", at: 70)
        c = t.c.snapshot.sync!
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(c).contains(lost.deviceID))
        XCTAssertFalse(RemovalRecords.removedDeviceIDs(c).contains(aID)); XCTAssertTrue(c.noteBound)
    }

    /// Desktop `test_every_honest_rotation_writes_a_note_with_authority` (rule 2 regression): Change sync password with
    /// a folder member revoked only over Wi-Fi (the new key file keeps it), then a lost removal: both notes list no
    /// kept member, so they bind on the rotator and on the device that adopts them.
    func test_every_honest_rotation_writes_a_note_with_authority() throws {
        let t = try Self.confirmedTrio()
        let bID = t.bID
        var snap = t.a.snapshot
        let b = t.b.snapshot.sync!.identity
        snap.sync!.lanPeers = [LanPeer(deviceID: bID, groupID: snap.sync!.groupID, name: "b",
                                       signingPublic: b.signingPublicKey, exchangePublic: b.exchangePublicKey,
                                       revoked: true)]  // revoked over Wi-Fi only
        t.a.snapshot = snap
        _ = try t.fsA.rotate(store: t.a, newPassword: G.newPassword, remove: [], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: G.cheapKDF)  // Change sync password
        XCTAssertTrue(try Self.members(t).contains(bID))
        let a2 = t.a.snapshot.sync!
        XCTAssertEqual(a2.epoch, 2)
        XCTAssertEqual(RemovalRecords.heldNote(a2)?.removed.contains(bID), false)
        XCTAssertTrue(a2.noteBound)
        _ = Self.run(t.fsC, t.c, "c1")
        XCTAssertEqual(t.c.snapshot.sync!.epoch, 2); XCTAssertTrue(t.c.snapshot.sync!.noteBound)
        _ = try t.fsA.rotate(store: t.a, newPassword: "amber kettle orbit 2046 thistle", remove: [bID], keep: nil,
                             random: DetRand("ra2"), clock: FixedClock(now: Self.now + 60), derive: G.cheapKDF)  // lost removal
        let a3 = t.a.snapshot.sync!
        XCTAssertEqual(RemovalRecords.heldNote(a3)?.removed, [bID]); XCTAssertTrue(a3.noteBound)
        _ = Self.run(t.fsC, t.c, "c2", at: 80)
        let c3 = t.c.snapshot.sync!
        XCTAssertEqual(c3.epoch, 3); XCTAssertTrue(c3.noteBound)
        XCTAssertEqual(RemovalRecords.removedDeviceIDs(c3), [bID])
    }

    // MARK: Swift fix wave review: the QR-paired host and re-joins

    /// The phone's QR-paired host (pinned in the Keychain, `FolderSync.pairedHost`) is a trusted signer on the folder
    /// run as over Wi-Fi (desktop state rule: an unrevoked Wi-Fi peer). On the phone C, A is a member still to
    /// confirm (`unackedMembers`), so only the pin trusts A: A's lost rotation removing B binds on C from the folder
    /// exactly when it binds through `acceptKeyUpdate` with the same pin, and stays unbound on both paths without it.
    func test_the_qr_paired_host_binds_its_rotation_from_the_folder_as_over_wifi() throws {
        let t = try G.Trio()
        let aID = t.aID, bID = t.bID
        var snap = t.c.snapshot
        snap.sync!.unackedMembers = [aID]
        t.c.snapshot = snap
        let a = t.a.snapshot.sync!.identity
        let pin = PinnedPeer(deviceID: aID, groupID: t.a.snapshot.sync!.groupID, signingPublic: a.signingPublicKey,
                             exchangePublic: a.exchangePublicKey, endpoint: nil)
        XCTAssertNil(RemovalRecords.trustedSigners(t.c.snapshot.sync!)[aID], "no confirmed member on C")
        XCTAssertEqual(RemovalRecords.trustedSigners(t.c.snapshot.sync!, paired: pin)[aID], a.signingPublicKey)
        _ = try t.fsA.rotate(store: t.a, newPassword: G.newPassword, remove: [bID], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: G.cheapKDF)
        let a2 = t.a.snapshot.sync!
        XCTAssertEqual(RemovalRecords.heldNote(a2)?.removed, [bID]); XCTAssertTrue(a2.noteBound)
        let before = t.c.snapshot
        let paired = try FolderSync(access: t.folder, installID: "c-install", pairedHost: pin)
        // The folder run, without and with the pin.
        _ = Self.run(t.fsC, t.c, "c1")
        XCTAssertEqual(t.c.snapshot.sync!.epoch, 2); XCTAssertFalse(t.c.snapshot.sync!.noteBound, "A is not trusted")
        t.c.snapshot = before
        _ = Self.run(paired, t.c, "c1")
        let folderRun = t.c.snapshot.sync!
        XCTAssertEqual(folderRun.epoch, 2); XCTAssertEqual(folderRun.key, a2.key)
        XCTAssertEqual(folderRun.rotationNote, a2.rotationNote)
        XCTAssertTrue(folderRun.noteBound, "the QR host's note binds from the folder")
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(folderRun).contains(bID))
        XCTAssertEqual(RemovalRecords.trustedSigners(folderRun, paired: pin)[aID], a.signingPublicKey)
        // The same rotation over Wi-Fi (A as the named host), without and with the pin.
        func overWifi(_ pinned: PinnedPeer?) -> (Bool, [SyncIssue]) {
            t.c.snapshot = before
            return LanRemoval.acceptKeyUpdate(store: t.c, peerID: aID, groupID: a2.groupID, epoch: 2,
                                              key: Base64.encode(a2.key), keyring: a2.keyring.map(Base64.encode),
                                              records: a2.removals, note: Base64.encode(a2.rotationNote!),
                                              host: aID, paired: pinned)
        }
        let unpinned = overWifi(nil)
        XCTAssertTrue(unpinned.0, "\(unpinned.1)"); XCTAssertFalse(t.c.snapshot.sync!.noteBound)
        let wifi = overWifi(pin)
        XCTAssertTrue(wifi.0, "\(wifi.1)")
        let wifiRun = t.c.snapshot.sync!
        XCTAssertEqual(wifiRun.epoch, 2); XCTAssertEqual(wifiRun.key, a2.key)
        XCTAssertEqual(wifiRun.rotationNote, folderRun.rotationNote)
        XCTAssertEqual(wifiRun.noteBound, folderRun.noteBound)
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(wifiRun).contains(bID))
    }

    /// Android review I1 checked on Swift (desktop `folder_transport` join keeps `removals` and `record_signers`): a
    /// device removed from the folder that joins again keeps the removal records and the record-signing keys it pinned
    /// for the members, so a member whose key was swapped is still found and its impostor still refused.
    func test_a_rejoin_keeps_the_pinned_record_signers() throws {
        let t = try Self.confirmedTrio()
        let aID = t.aID, bID = t.bID
        let bKey = t.b.snapshot.sync!.identity.signingPublicKey
        let pins = t.c.snapshot.sync!.recordSigners
        XCTAssertEqual(pins[aID], Base64.encode(t.a.snapshot.sync!.identity.signingPublicKey))
        XCTAssertEqual(pins[bID], Base64.encode(bKey))
        _ = try Self.drop(t, [t.cID])
        _ = Self.run(t.fsC, t.c, "c1")
        let removals = t.c.snapshot.sync!.removals
        XCTAssertFalse(removals.isEmpty)
        _ = try t.fsC.join(store: t.c, deviceName: "iPhone again", random: DetRand("c-again"),
                           clock: FixedClock(now: Self.now + 50), passwordKey: G.cheapKey(G.password))
        let after = t.c.snapshot.sync!
        XCTAssertEqual(after.recordSigners[aID], pins[aID]); XCTAssertEqual(after.recordSigners[bID], pins[bID])
        XCTAssertTrue(Set(removals).isSubset(of: Set(after.removals)))
        // A swapped key for B is a changed signer, and a record made with it under B's id is refused.
        let other = try DeviceIdentity.generate(random: DetRand("impostor"))
        let impostor = try DeviceIdentity(deviceID: bID, signingPrivate: other.signingPrivateKey,
                                          exchangePrivate: other.exchangePrivateKey)
        XCTAssertEqual(RemovalRecords.changedSigners(after, [bID: Base64.encode(impostor.signingPublicKey)]), [bID])
        XCTAssertEqual(RemovalRecords.changedSigners(after, [bID: Base64.encode(bKey)]), [])
        let forged = try RemovalRecords.make(identity: impostor, kind: "drop", groupID: after.groupID, deviceID: aID,
                                             epoch: after.epoch, issuedAt: Self.now + 60)
        XCTAssertThrowsError(try RemovalRecords.verify(forged, groupID: after.groupID,
                                                       signers: RemovalRecords.trustedSigners(after)))
        XCTAssertNotEqual(RemovalRecords.trustedSigners(after)[bID], impostor.signingPublicKey)
    }
}

/// A folder whose removal records cannot be written (desktop test: `write_removal_record` patched to fail).
final class NoRecordWrites: FolderAccess, @unchecked Sendable {
    let inner: any FolderAccess
    init(_ inner: any FolderAccess) { self.inner = inner }
    func list(_ dir: String) throws -> [String] { try inner.list(dir) }
    func read(_ path: String, limit: Int) throws -> [UInt8] { try inner.read(path, limit: limit) }
    func writeAtomic(_ path: String, _ data: [UInt8]) throws {
        if path.hasSuffix(RemovalRecords.suffix) { throw FolderAccessError.io("no record writes") }
        try inner.writeAtomic(path, data)
    }
    func remove(_ path: String) throws { try inner.remove(path) }
    func exists(_ path: String) -> Bool { inner.exists(path) }
}
