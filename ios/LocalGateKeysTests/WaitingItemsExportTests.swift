import XCTest
import AppShared
@testable import LocalGateKeys

/// Items waiting for Pro (contract 2026-12-01 "free-import-locked-items"): export is never Pro-gated, so a waiting
/// item still leaves in the CSV, CXF and encrypted backup files (only travel mode and view-only logins are left out);
/// and a save that changes the waiting list tells the app, so the publishers follow without a store commit.
@MainActor
final class WaitingItemsExportTests: XCTestCase {
    static let loginID = "22222222-2222-4222-8222-222222222222"
    static let noteID = "11111111-1111-4111-8111-111111111111"
    static let loginRecord = rec(["id": .string(loginID), "kind": .string("web"), "label": .string("Bank"),
                                  "username": .string("sam"), "password": .string("hunter2"),
                                  "scope": rec(["origin": .string("https://bank.example")]), "updated_at": .int(1_790_000_000)])
    static let noteRecord = rec(["id": .string(noteID), "kind": .string("note"), "title": .string("Cabin"),
                                 "payload": rec(["body": .string("x"), "fields": .array([])]),
                                 "created_at": .int(1_790_000_000), "updated_at": .int(1_790_000_000)])

    override func tearDown() {
        LockedItemsBox.shared.ids = []
        LockedItemsBox.shared.isPro = false
        super.tearDown()
    }

    func testExportsIncludeWaitingItems() async throws {
        let store = MemoryStore(snapshot([Self.loginRecord, Self.noteRecord]))
        let local = InMemoryPhoneLocal(LocalData(lockedItems: LockedItemsList(ids: [Self.loginID, Self.noteID])))
        LockedItemsBox.shared.ids = [Self.loginID, Self.noteID]
        LockedItemsBox.shared.isPro = false
        var exporter = VaultExporter(store: store, isPro: { false }, appVersion: "1.2.0",
                                     fallbackDeviceID: { "0123456789abcdef0123456789abcdef" },
                                     now: { Date(timeIntervalSince1970: 1_800_000_000) }, random: SystemRandomSource())
        exporter.leftOut = { snap in PhoneFeaturePack.exportLeftOut(snap, local: local) }
        XCTAssertEqual(PhoneFeaturePack.exportLeftOut(try store.load(), local: local), [], "waiting is not left out")
        XCTAssertTrue(try exporter.csvText().contains("hunter2"))
        XCTAssertEqual(Set(try exporter.cxfChoices().map(\.id)), [Self.loginID, Self.noteID])
        XCTAssertEqual(try exporter.cxfData(ids: [Self.loginID, Self.noteID]).count, 2)
        let password = "correct horse battery"
        let data = try await exporter.encryptedBackupData(password: password, confirmation: password)
        let payload = try PhoneBackup.open(data, password: password)
        XCTAssertEqual(Set(payload.states.map(\.id)), [Self.loginID, Self.noteID])
    }

    func testAWaitingListSaveTellsTheAppOnlyWhenTheListChanges() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("phone-local-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let local = PhoneLocalData(directory: dir, key: [UInt8](repeating: 7, count: 32))
        var told = 0
        local.onLockedItemsChange = { told += 1 }
        var data = LocalData.empty
        data.lockedItems = LockedItemsList(ids: [Self.loginID, Self.noteID])
        try local.commitLocalData(data)
        XCTAssertEqual(told, 1)
        XCTAssertEqual(LockedItemsBox.shared.ids, [Self.loginID, Self.noteID])
        // "Use this item": the id leaves the list (no store commit).
        data.lockedItems = LockedItemsList(ids: [Self.noteID])
        try local.commitLocalData(data)
        XCTAssertEqual(told, 2)
        // A save that keeps the list (a reminder, Recently deleted) says nothing.
        try local.commitLocalData(data)
        XCTAssertEqual(told, 2)
    }
}
