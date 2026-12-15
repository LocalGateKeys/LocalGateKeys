import XCTest
import AppShared
@testable import LocalGateKeys

/// Restoring an encrypted phone backup (`.lgkm`) on the iPhone, as the Mac's `ImportExportModelTests` restore
/// tests: iPhone and Android vectors, preview before Restore, merge (never a wipe), deletions to Recently deleted,
/// document files (format 2), the same-device rule (add-only into a vault with data, all of it into an empty one)
/// and the free-plan limit.
@MainActor
final class ImportRestoreTests: XCTestCase {
    private static let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    private static let password = "correct horse battery staple 42"
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-restore-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    private func vector(_ name: String) -> URL { Self.repo.appendingPathComponent("tests/vectors/backup/\(name)/backup.lgkm") }

    private func model(_ store: MemoryStore, isPro: Bool = true, installID: String = "iphone-install-1",
                       local: InMemoryPhoneLocal? = nil, blobs: (any AttachmentBlobStore)? = nil,
                       afterCommit: @escaping () -> Void = {}) -> ImportExportModel {
        ImportExportModel(importer: VaultImporter(store: store, isPro: { isPro }, now: { Date(timeIntervalSince1970: 1_800_000_000) },
                                                  random: SystemRandomSource(), afterCommit: afterCommit),
                          fallbackDeviceID: { installID }, local: local, blobs: blobs, licenseKeys: [:])
    }

    func testRestoreIOSAndAndroidVectors() async throws {
        let store = MemoryStore()
        var notified = 0
        let m = model(store, afterCommit: { notified += 1 })
        for name in ["from_ios", "from_android"] {
            let wrong = await m.restorePhoneBackup(url: vector(name), password: "wrong")
            XCTAssertNil(wrong)
            XCTAssertEqual(m.passwordRequest?.error, ImportExportModel.wrongBackupPassword)
            let planned = await m.restorePhoneBackup(url: vector(name), password: Self.password)
            XCTAssertNotNil(planned, name)
            let preview = try XCTUnwrap(m.restore, name)
            XCTAssertFalse(preview.lines.isEmpty)
            XCTAssertTrue(m.hasImportStep, "the preview is on screen")
            XCTAssertEqual(store.commits, name == "from_ios" ? 0 : 1, "nothing is written before Restore")
            let before = Set(store.snapshot.records.keys)
            let done = await m.commitRestore()
            XCTAssertNotNil(done, name)
            XCTAssertNil(m.restore)
            XCTAssertTrue(m.message?.hasPrefix(ImportExportModel.restoredMessage) ?? false, m.message ?? "")
            XCTAssertTrue(before.isSubset(of: Set(store.snapshot.records.keys)), "a restore never wipes")
        }
        XCTAssertTrue(store.snapshot.meta.values.contains(where: \.deleted), "tombstones are kept")
        XCTAssertGreaterThan(notified, 0, "the sync is told about the restore")
    }

    func testImportFileDetectsBackupByExtensionAndContent() async throws {
        let m = model(MemoryStore())
        await m.importFile(url: vector("from_android"))
        XCTAssertEqual(m.passwordRequest?.isPhoneBackup, true)
        XCTAssertEqual(m.passwordRequest?.prompt, ImportExportModel.backupPasswordPrompt)
        await m.submitPassword(Self.password)
        XCTAssertNil(m.passwordRequest)
        XCTAssertNotNil(m.restore)
        m.cancelRestore()
        XCTAssertNil(m.restore)

        // Renamed (no .lgkm extension): found by its content.
        let renamed = dir.appendingPathComponent("backup.bin")
        try FileManager.default.copyItem(at: vector("from_ios"), to: renamed)
        await m.importFile(url: renamed)
        XCTAssertEqual(m.passwordRequest?.isPhoneBackup, true)
        await m.submitPassword("wrong")
        XCTAssertEqual(m.passwordRequest?.error, ImportExportModel.wrongBackupPassword, "a wrong password asks again")
    }

    func testRestoreMovesBackupDeletionsToRecentlyDeleted() async throws {
        let store = MemoryStore()
        let id = "44444444-aaaa-4000-8000-000000000004"   // tombstoned in the vectors with vv {A: 1, C: 1}
        let note: JSONValue = .object(["ns": .string("item"), "schema": .int(1), "updated_at": .int(1_789_000_000),
                                       "record": .object(["id": .string(id), "kind": .string("note"), "title": .string("Old note"),
                                                          "favorite": .bool(false), "tags": .array([]),
                                                          "created_at": .int(1_789_000_000), "updated_at": .int(1_789_000_000),
                                                          "payload": .object(["body": .string("x"), "fields": .array([]),
                                                                              "template_id": .null])])])
        // Held here at the phone's older version (device A, counter 1), so the backup's delete wins.
        let view = try SyncMeta.localView(records: [id: note], meta: [:], device: "a1111111-0000-4000-8000-00000000000a",
                                          now: 1_789_000_000)
        store.snapshot = StoreSnapshot(records: [id: note], meta: view.meta, revision: 1)
        let local = InMemoryPhoneLocal()
        let m = model(store, local: local)
        _ = await m.restorePhoneBackup(url: vector("from_ios"), password: Self.password)
        XCTAssertTrue(m.restore?.lines.contains("1 items moved to Recently deleted (deleted on the phone)") ?? false,
                      "\(m.restore?.lines ?? [])")
        let done = await m.commitRestore()
        XCTAssertNotNil(done)
        XCTAssertNil(store.snapshot.records[id], "deleted in the vault, as the backup did")
        let trash = try XCTUnwrap(local.localData?.trash)
        XCTAssertEqual(trash.count, 1, "kept in Recently deleted, not purged")
        XCTAssertEqual((try trash[0].record()).objectValue?["id"], .string(id))
    }

    func testRestoreWithoutRecentlyDeletedDeletesNothing() async throws {
        let store = MemoryStore()
        let id = "44444444-aaaa-4000-8000-000000000004"
        let note: JSONValue = .object(["ns": .string("item"), "schema": .int(1), "updated_at": .int(1_789_000_000),
                                       "record": .object(["id": .string(id), "kind": .string("note"), "title": .string("Old note"),
                                                          "favorite": .bool(false), "tags": .array([]),
                                                          "created_at": .int(1_789_000_000), "updated_at": .int(1_789_000_000),
                                                          "payload": .object(["body": .string("x"), "fields": .array([]),
                                                                              "template_id": .null])])])
        let view = try SyncMeta.localView(records: [id: note], meta: [:], device: "a1111111-0000-4000-8000-00000000000a",
                                          now: 1_789_000_000)
        store.snapshot = StoreSnapshot(records: [id: note], meta: view.meta, revision: 1)
        let m = model(store)
        _ = await m.restorePhoneBackup(url: vector("from_ios"), password: Self.password)
        let done = await m.commitRestore()
        XCTAssertNil(done)
        XCTAssertEqual(m.message, "Nothing was restored: Recently deleted couldn't be updated.")
        XCTAssertNotNil(store.snapshot.records[id], "the item is never lost from both")
    }

    func testRestoreFormat2StoresTheDocumentFile() async throws {
        let store = MemoryStore()
        let blobs = BlobFolder(root: dir)
        let m = model(store, blobs: blobs)
        let planned = await m.restorePhoneBackup(url: vector("format2"), password: Self.password)
        XCTAssertNotNil(planned)
        let lines = try XCTUnwrap(m.restore?.lines)
        XCTAssertTrue(lines.contains("1 document files from the backup"), "\(lines)")
        XCTAssertTrue(blobs.ids().isEmpty, "the preview stores nothing")
        let done = await m.commitRestore()
        XCTAssertNotNil(done)
        XCTAssertEqual(blobs.ids(), ["ed412dc40eb91d245ba4f0a9332e5e97c0802388ed585c73f3ee2cc51275aaa2"])
        let doc = try XCTUnwrap(store.snapshot.records["88888888-aaaa-4000-8000-000000000008"])
        XCTAssertEqual(try AttachmentDocuments.open(doc, blobs: blobs).data.count, 24)
        XCTAssertTrue(m.message?.contains("1 document files restored.") ?? false, m.message ?? "")
    }

    func testRestoreWithoutAttachmentStoreLeavesDocumentOut() async throws {
        let store = MemoryStore()
        let m = model(store)
        _ = await m.restorePhoneBackup(url: vector("format2"), password: Self.password)
        _ = await m.commitRestore()
        XCTAssertNil(store.snapshot.records["88888888-aaaa-4000-8000-000000000008"])
        XCTAssertTrue(m.message?.contains("1 document was not restored: its file is not in this backup.") ?? false,
                      m.message ?? "")
    }

    /// Free plan, Ruling B (owner decision 2026-11-19, C): a login whose new 2FA key cannot be kept as a hidden field
    /// (50 custom fields already) is restored with its key as it is; the summary has no held-back line and does not
    /// count it as unreadable.
    func testFreePlanRestoresALoginWhoseTwoFactorKeyHasNoRoomAsItIs() throws {
        var backup = try PhoneBackup.open(Data(contentsOf: vector("from_android")), password: Self.password)
        let id = "11111111-aaaa-4000-8000-000000000001"
        let index = try XCTUnwrap(backup.states.firstIndex { $0.id == id })
        guard case .object(var w)? = backup.states[index].item, case .object(var r)? = w["record"] else {
            return XCTFail("backup vector shape")
        }
        r["custom_fields"] = .array((0..<50).map { i -> JSONValue in
            .object(["name": .string("Field \(i)"), "value": .string("v"), "hidden": .bool(false)])
        })
        w["record"] = .object(r)
        backup.states[index].item = .object(w)
        let plan = try PhoneBackup.restoreStates(backup, into: StoreSnapshot(), device: "d4444444-0000-4000-8000-00000000000d",
                                                 now: 1_790_100_000, freeSlots: 20, totpAllowed: false)
        guard case .object(let pw)? = plan.records[id], case .object(let pr)? = pw["record"] else {
            return XCTFail("the login is restored")
        }
        guard case .object(let key)? = pr["totp"], case .object(let sent)? = r["totp"] else {
            return XCTFail("the login keeps its 2FA key")
        }
        XCTAssertEqual(key["secret"], sent["secret"])
        XCTAssertEqual(plan.totpAsField, 0)
        let lines = ImportExportModel.previewLines(plan)
        XCTAssertFalse(lines.contains { $0.contains("Pro") }, "\(lines)")
        XCTAssertEqual(lines.contains("\(plan.skipped) items this version cannot read will be skipped"), plan.skipped > 0, "\(lines)")
        XCTAssertFalse(ImportExportModel.previewLines(plan, done: true).contains { $0.contains("Pro") })
    }

    /// Pending check 2026-11-20: the restore lines read "1 new item", not "1 new items" (English plural forms in the
    /// app's string catalogue, the same keys `previewLines` uses).
    func testRestoreLinesUseSingularForOne() {
        let one = 1, two = 2
        XCTAssertEqual(String(localized: "\(one) new items"), "1 new item")
        XCTAssertEqual(String(localized: "\(two) new items"), "2 new items")
        XCTAssertEqual(String(localized: "\(one) items differ from the backup and were left unchanged"),
                       "1 item differs from the backup and was left unchanged")
        XCTAssertEqual(String(localized: "\(one) items updated from the backup"), "1 item updated from the backup")
        XCTAssertEqual(String(localized: "\(one) 2FA keys kept as hidden fields (2FA codes need Pro)"),
                       "1 2FA key kept as a hidden field (2FA codes need Pro)")
        XCTAssertEqual(String(localized: "\(two) 2FA keys kept as hidden fields (2FA codes need Pro)"),
                       "2 2FA keys kept as hidden fields (2FA codes need Pro)")
    }

    func testFreePlanHoldsBackItemsPastTheLimit() async throws {
        let store = MemoryStore()
        let m = model(store, isPro: false)
        let result = await m.restorePhoneBackup(url: vector("from_android"), password: Self.password)
        let planned = try XCTUnwrap(result)
        XCTAssertLessThanOrEqual(planned.created, ItemLimit.freeItems)
        if planned.limited > 0 {
            XCTAssertTrue(m.restore?.lines.contains { $0.contains("held back by the free plan") } ?? false)
        }
        let done = await m.commitRestore()
        XCTAssertEqual(done?.limited, planned.limited)

        // A backup that is always past the free limit, so the held-back path is checked every run.
        let full = MemoryStore()
        let pro = model(full)
        let csv = dir.appendingPathComponent("Many.csv")
        let lines = (0..<(ItemLimit.freeItems + 3)).map { "Site \($0),https://site\($0).example,ada,pw-\($0),," }
        try Data(("Title,URL,Username,Password,Notes,OTPAuth\n" + lines.joined(separator: "\n") + "\n").utf8).write(to: csv)
        await pro.importFile(url: csv)
        _ = await pro.commitReview()
        XCTAssertEqual(full.snapshot.itemRecords.count, ItemLimit.freeItems + 3)
        let exporter = VaultExporter(store: full, isPro: { true }, appVersion: "1.0.0", fallbackDeviceID: { "other-install" },
                                     now: { Date(timeIntervalSince1970: 1_800_000_000) }, random: SystemRandomSource())
        let backup = dir.appendingPathComponent("Many.lgkm")
        let sealed = try await exporter.encryptedBackupData(password: "a long backup password",
                                                            confirmation: "a long backup password")
        try sealed.write(to: backup)
        let free = model(MemoryStore(), isPro: false)
        let restored = await free.restorePhoneBackup(url: backup, password: "a long backup password")
        let heldBack = try XCTUnwrap(restored)
        XCTAssertEqual(heldBack.created, ItemLimit.freeItems)
        XCTAssertEqual(heldBack.limited, 3)
        XCTAssertTrue(free.restore?.lines.contains { $0.contains("held back by the free plan") } ?? false,
                      "\(free.restore?.lines ?? [])")
    }

    /// A backup this iPhone made (UX 2026-11, add-only): into a vault with data only the items missing here come
    /// back; an item still here is never changed, even when the backup's copy differs, and nothing is deleted or
    /// duplicated. Into an empty vault (the app reinstalled, the keychain install id kept) all of it is restored.
    func testOwnBackupAddsOnlyMissingItemsAndRestoresFullyWhenEmpty() async throws {
        let store = MemoryStore()
        let importer = model(store)
        let csv = dir.appendingPathComponent("Passwords.csv")
        try Data(("Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com,ada,pw-one,,\n"
                  + "Shop,https://shop.example,bob,pw-two,,\nBank,https://bank.example,cy,pw-three,,\n").utf8).write(to: csv)
        await importer.importFile(url: csv)
        _ = await importer.commitReview()
        XCTAssertEqual(store.snapshot.itemRecords.count, 3)
        let exporter = VaultExporter(store: store, isPro: { true }, appVersion: "1.0.0", fallbackDeviceID: { "iphone-install-1" },
                                     now: { Date(timeIntervalSince1970: 1_800_000_000) }, random: SystemRandomSource())
        let data = try await exporter.encryptedBackupData(password: "a long backup password", confirmation: "a long backup password")
        let url = dir.appendingPathComponent("LocalGateKeys-Backup.lgkm")
        try data.write(to: url)

        // After the backup: one item deleted here, one changed here, one as it was.
        let ids = store.snapshot.itemRecords.keys.sorted()
        let (gone, edited, kept) = (ids[0], ids[1], ids[2])
        guard case .object(var wrapper)? = store.snapshot.records[edited], case .object(var record)? = wrapper["record"] else {
            return XCTFail("not a wrapper")
        }
        record["title"] = .string("Changed on this iPhone")
        wrapper["record"] = .object(record)
        store.snapshot.records[edited] = .object(wrapper)
        store.snapshot.records[gone] = nil
        let changedHere = store.snapshot.records[edited], keptHere = store.snapshot.records[kept]

        let same = model(store)
        let ownPlan = await same.restorePhoneBackup(url: url, password: "a long backup password")
        XCTAssertEqual(ownPlan?.created, 1)
        XCTAssertEqual(ownPlan?.updated, 0)
        let lines = same.restore?.lines ?? []
        XCTAssertEqual(lines.first, ImportExportModel.ownBackupNote)
        XCTAssertTrue(lines.contains { $0.contains("already here") }, "\(lines)")
        XCTAssertTrue(lines.contains { $0.contains("left unchanged") }, "\(lines)")
        let done = await same.commitRestore()
        XCTAssertEqual(done?.created, 1)
        XCTAssertNotNil(store.snapshot.records[gone], "the item deleted here came back")
        XCTAssertEqual(store.snapshot.records[edited], changedHere, "this iPhone's copy is never overwritten")
        XCTAssertEqual(store.snapshot.records[kept], keptHere)
        XCTAssertEqual(store.snapshot.itemRecords.count, 3, "no conflict copy and nothing deleted")
        XCTAssertTrue(same.message?.contains("left unchanged") ?? false, same.message ?? "")

        // Restoring it again adds nothing.
        let again = model(store)
        let second = await again.restorePhoneBackup(url: url, password: "a long backup password")
        XCTAssertEqual(second?.created, 0)
        XCTAssertEqual(second?.updated, 0)

        let fresh = MemoryStore()
        let reinstalled = model(fresh)
        let planned = await reinstalled.restorePhoneBackup(url: url, password: "a long backup password")
        XCTAssertEqual(planned?.created, 3)
        _ = await reinstalled.commitRestore()
        XCTAssertEqual(Set(fresh.snapshot.records.keys), Set(store.snapshot.records.keys))
    }

    /// "Test now" on a backup this iPhone exported: passes with the backup password (device report: "can't be read").
    @MainActor
    func testRestoreTestPassesOnAnExportedBackup() async throws {
        let store = MemoryStore()
        let csv = dir.appendingPathComponent("one.csv")
        try Data("Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com,ada,pw-one,,\n".utf8).write(to: csv)
        let importer = model(store)
        await importer.importFile(url: csv)
        _ = await importer.commitReview()
        let exporter = VaultExporter(store: store, isPro: { true }, appVersion: "1.0.0", fallbackDeviceID: { "iphone-install-1" },
                                     now: { Date(timeIntervalSince1970: 1_800_000_000) }, random: SystemRandomSource())
        let url = try await exporter.encryptedBackup(password: "a long backup password", confirmation: "a long backup password")
        let defaults = scratchDefaults("restore-test")
        let restoreTest = RestoreTestModel(folder: dir.appendingPathComponent("state"), defaults: defaults)
        let result = await restoreTest.run(backup: url, restore: RestoreTest.phoneBackup(password: "a long backup password"))
        XCTAssertTrue(result.ok, "reason: \(result.reason)")
        XCTAssertEqual(result.items, 1)
    }
}

private extension XCTestCase {
    /// A fresh UserDefaults suite whose plist is removed again when the test ends.
    func scratchDefaults(_ prefix: String) -> UserDefaults {
        let name = "\(prefix)-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults().removePersistentDomain(forName: name) }
        return UserDefaults(suiteName: name)!
    }
}
