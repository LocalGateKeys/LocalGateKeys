import XCTest
import Darwin
import LGKCore
@testable import AppSharedMac

/// A store that applies changes like LocalStore (a stale base is refused).
private final class AuditMemoryStore: ItemStore, @unchecked Sendable {
    var snapshot = StoreSnapshot()
    func load() throws -> StoreSnapshot { snapshot }
    func commit(_ change: StoreChange) throws {
        guard change.baseRevision == snapshot.revision else {
            throw LocalStoreError.stale(expected: change.baseRevision, actual: snapshot.revision)
        }
        snapshot = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync, revision: snapshot.revision + 1)
    }
}

/// Item history restore and Pro access rules, the backup password rule, the plain-secrets scan's file reads, the
/// Security centre's issue counts, and reminder notifications that already fired at 09:00.
@MainActor
final class MacAuditFixesTests: XCTestCase {
    private func record(access: JSONValue? = nil) -> [String: JSONValue] {
        var r = EditorModel.newRecord(kind: .web, now: 1_700_000_000, random: SystemRandomSource())
        r["label"] = .string("Bank"); r["username"] = .string("alex"); r["password"] = .string("pw-1")
        var scope: [String: JSONValue] = ["origin": .string("https://bank.example")]
        if let access { scope[AccessRules.scopeKey] = access }
        r["scope"] = .object(scope)
        return r
    }

    private func put(_ store: AuditMemoryStore, _ r: [String: JSONValue]) throws {
        let id = try XCTUnwrap(r["id"]?.stringValue)
        var snap = try store.load()
        snap.records[id] = Wrapper.make(ns: .entry, record: try Normalise.normalForm(ns: .entry, record: .object(r)))
        try store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync))
    }

    private func access(_ store: AuditMemoryStore, _ id: String) throws -> JSONValue? {
        guard case .object(let w)? = try store.load().records[id], case .object(let r)? = w["record"] else { return nil }
        return r["scope"]?.objectValue?[AccessRules.scopeKey]
    }

    func testRestoringAnEarlierAccessRuleIsPro() throws {
        let store = AuditMemoryStore()
        var ruled = record(access: .object(["copy": .string("once")]))
        try put(store, ruled)
        let id = try XCTUnwrap(ruled["id"]?.stringValue)
        ruled = try XCTUnwrap({ () -> [String: JSONValue]? in
            guard case .object(let w)? = try store.load().records[id], case .object(let r)? = w["record"] else { return nil }
            return r
        }())
        var plain = record()
        plain["id"] = .string(id)
        try put(store, plain)
        let row = try ItemHistory.Row(snapshotID: UUID().uuidString.lowercased(), itemID: id, ns: Namespace.entry.rawValue,
                                      createdAt: 1_700_000_000, changeType: .update, record: .object(ruled))
        let free = MacItemHistoryModel(store: store, rows: { [row] }, isPro: { false }, now: { 1_800_000_000 })
        XCTAssertEqual(free.restore(row, path: "scope.access.copy", id: id), .needsPro, "a free plan cannot bring back a Pro rule")
        XCTAssertNil(try access(store, id), "nothing written")
        let pro = MacItemHistoryModel(store: store, rows: { [row] }, isPro: { true }, now: { 1_800_000_000 })
        XCTAssertEqual(pro.restore(row, path: "scope.access.copy", id: id), .saved)
        XCTAssertEqual(try access(store, id), .object(["copy": .string("once")]))
    }

    func testBackupPasswordRuleCountsCodePointsAndBytes() {
        // "é" as e + combining accent is two code points but one character: 6 of them are 12 code points.
        let combining = String(repeating: "e\u{301}", count: 6)
        XCTAssertNil(RecoveryCentreModel.checkCreate(password: combining, confirm: combining, master: "master password"))
        // The same text, precomposed, is other bytes: not a match (the key is derived from the bytes).
        let precomposed = String(repeating: "\u{E9}", count: 12)
        XCTAssertEqual(RecoveryCentreModel.checkCreate(password: precomposed, confirm: String(repeating: "e\u{301}", count: 12),
                                                       master: "master password"), RecoveryCentreModel.mismatch)
        XCTAssertEqual(RecoveryCentreModel.checkCreate(password: "short", confirm: "short", master: "m"), RecoveryCentreModel.tooShort)
    }

    func testScanReadsRefuseALinkedFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-scan-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let target = dir.appendingPathComponent("elsewhere.txt")
        try Data("API_KEY=abc123\n".utf8).write(to: target)
        let env = dir.appendingPathComponent(".env")
        try Data("API_KEY=abc123\n".utf8).write(to: env)
        XCTAssertEqual(SecretScanner.readText(env), "API_KEY=abc123\n")
        XCTAssertNotNil(SecretScanner.readData(env))
        // The .env swapped for a link after the scan: never read through it.
        try FileManager.default.removeItem(at: env)
        try FileManager.default.createSymbolicLink(at: env, withDestinationURL: target)
        XCTAssertNil(SecretScanner.readText(env))
        XCTAssertNil(SecretScanner.readData(env))
        XCTAssertNil(SecretScanner.openRegular(dir), "a folder is not a regular file")
    }

    func testIssueCountsLeaveOutLoginsThatAreGone() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let logins = ["a", "b"].map {
            HealthLogin(id: $0, title: $0, password: "password", hasTOTP: true, updatedAt: now, urls: ["https://\($0).example.com"])
        }
        let features = SiteFeatures(sites: [:], matcher: URLMatcher(rules: nil))
        let health = VaultHealth.compute(logins, breached: ["a", "b"], now: now, cache: StrengthCache(), features: features)
        XCTAssertEqual(health.weak, ["a", "b"])
        // "b" was deleted after the health was computed: no list counts it.
        let issues = SecurityModel.issues(health, titles: ["a": "Alpha"])
        XCTAssertEqual(issues.first { $0.key == .breached }?.count, 1)
        XCTAssertEqual(issues.first { $0.key == .weak }?.count, 1)
        XCTAssertEqual(issues.first { $0.key == .weak }?.actionLabel, "Review 1")
        XCTAssertEqual(issues.first { $0.key == .reused }?.count, 1)
    }

    private final class Now { var date = Date(timeIntervalSince1970: 1_792_908_000) } // 2026-10-25 06:00 UTC

    func testReminderShownAtNineIsNotRepeatedLaterThatDay() async throws {
        var utc = Calendar(identifier: .gregorian)
        utc.timeZone = TimeZone(identifier: "UTC")!
        let centre = RemindersModelTests.FakeCentre()
        let settings = AppSettings(defaults: UserDefaults(suiteName: "lgk-audit-\(UUID().uuidString)")!)
        let now = Now()
        let notifier = ReminderNotifier(centre: centre, settings: settings, clock: { now.date }, calendar: utc)
        notifier.markUnlocked()
        let noteID = "6f1d2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b"
        let items = [VaultItem(id: noteID, record: ["kind": .string("note"), "title": .string("Passport")])!]
        let reminder = LocalData.Reminder(id: "00000000-0000-4000-8000-000000000001", itemID: noteID, dueDate: "2026-10-25",
                                          leadDays: 0, status: .pending, snoozeUntil: "")
        let key = ReminderNotifier.prefix + reminder.id
        // 06:00: the 09:00 request.
        _ = await notifier.reschedule([reminder], items: items)
        XCTAssertEqual(centre.pending[key]?.at, .at(DateComponents(year: 2026, month: 10, day: 25, hour: 9, minute: 0)))
        // 09:00 passes: it fires (gone from pending, shown).
        centre.pending[key] = nil
        centre.delivered.insert(key)
        now.date = Date(timeIntervalSince1970: 1_792_929_600) // 12:00 UTC
        let later = await notifier.reschedule([reminder], items: items)
        XCTAssertNil(centre.pending[key], "no second, immediate notification the same day")
        XCTAssertEqual(later.notifiedToday, [reminder.id], "recorded as notified today")
        XCTAssertTrue(centre.delivered.contains(key), "the shown one stays")
    }
}
