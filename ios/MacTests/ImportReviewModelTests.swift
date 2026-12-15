import XCTest
import LGKCore
@testable import AppSharedMac

/// Applies changes like LocalStore (a stale base is refused) and counts the commits.
private final class ReviewMemoryStore: ItemStore, @unchecked Sendable {
    var snapshot = StoreSnapshot()
    private(set) var commits = 0
    func load() throws -> StoreSnapshot { snapshot }
    func commit(_ change: StoreChange) throws {
        guard change.baseRevision == snapshot.revision else {
            throw LocalStoreError.stale(expected: change.baseRevision, actual: snapshot.revision)
        }
        snapshot = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync, revision: snapshot.revision + 1)
        commits += 1
    }
}

private final class CommitLog: @unchecked Sendable {
    private let lock = NSLock()
    private var calls: [Bool] = []
    func add(_ fromSync: Bool) { lock.withLock { calls.append(fromSync) } }
    var all: [Bool] { lock.withLock { calls } }
}

/// The review model shared by the Mac and iPhone imports: Windows `import_workflow.py` duplicates, decisions,
/// free-plan slots ("Needs Pro"), two-factor keys on the free plan and the save-time caps.
@MainActor
final class ImportReviewModelTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let otp = "otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    private func login(_ host: String, _ user: String = "ada", _ password: String = "pw", otp: String? = nil,
                       title: String? = nil) -> ImportCandidate {
        ImportCandidate(title: title ?? host, kind: .login(LoginFields(url: "https://\(host)/login", username: user,
                                                                      password: password, notes: "", otpauth: otp)))
    }

    private func model(_ candidates: [ImportCandidate], skipped: [ImportSkip] = [], store: ReviewMemoryStore,
                       freeSlots: Int? = nil) throws -> ImportReviewModel {
        ImportReviewModel(result: LGKCore.ImportResult(candidates: candidates, skipped: skipped), snapshot: try store.load(),
                          freeSlots: freeSlots, now: { [now] in now }, random: SystemRandomSource())
    }

    private func records(_ store: ReviewMemoryStore, ns: Namespace) -> [[String: JSONValue]] {
        store.snapshot.records.values.compactMap { w -> [String: JSONValue]? in
            guard case .object(let o) = w, o["ns"] == .string(ns.rawValue) else { return nil }
            return o["record"]?.objectValue
        }
    }

    private func seed(_ store: ReviewMemoryStore, _ candidates: [ImportCandidate]) async throws {
        _ = try await model(candidates, store: store).commit(to: store)
    }

    func testDuplicateDefaultsToSkip() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com")])
        let m = try model([login("a.com"), login("b.com"), login("b.com")], store: store)
        XCTAssertEqual(m.rows.map(\.status), [.duplicate, .new, .duplicate])
        XCTAssertEqual(m.rows.map(\.decision), [.skip, .create, .skip])
        XCTAssertNotNil(m.rows[0].targetID)
        XCTAssertNil(m.rows[2].targetID, "a repeat inside the import has no vault target")
        XCTAssertTrue(m.conflicts.isEmpty, "identical duplicates are not conflicts")
        // A repeat with a different password is a conflict group (spec 2026-11-21-import-conflicts), not a note copy.
        let differing = try model([login("c.com", "ada", "one"), login("c.com", "ada", "two")], store: store)
        XCTAssertEqual(differing.rows[1].status, .duplicate)
        XCTAssertEqual(differing.conflicts.count, 1)
        XCTAssertEqual(differing.rows.map(\.conflictGroup), [0, 0])
        XCTAssertEqual(differing.rows.map(\.decision), [.create, .skip], "undated: the first row is kept, the other consumed")
        differing.set(.keepBoth, for: differing.rows[1].id)
        XCTAssertEqual(differing.rows[1].decision, .skip, "a conflict group's rows follow the group's decision")
        XCTAssertTrue(differing.listedRows.isEmpty)
        XCTAssertFalse(differing.issues.contains { $0.contains("different password") }, "\(differing.issues)")
    }

    func testConflictOffersReplaceOrMerge() async throws {
        let store = ReviewMemoryStore()
        let note = { (body: String) in ImportCandidate(title: "Alarm code", kind: .note(NoteFields(notes: body))) }
        try await seed(store, [note("old")])
        let m = try model([note("new")], store: store)
        let row = m.rows[0]
        XCTAssertEqual(row.status, .conflict)
        XCTAssertEqual(row.decision, .skip)
        XCTAssertTrue(m.conflicts.isEmpty, "only logins form conflict groups")
        let target = try XCTUnwrap(row.targetID)
        m.set(.create, for: row.id)
        XCTAssertEqual(m.rows[0].decision, .skip, "an existing item cannot be added again")
        m.set(.merge(target), for: row.id)
        XCTAssertEqual(m.rows[0].decision, .merge(target))
        m.set(.replace(target), for: row.id)
        XCTAssertEqual(m.rows[0].decision, .replace(target))
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 0, updated: 1, skipped: 0, limited: 0))
        let rec = try XCTUnwrap(records(store, ns: .item).first)
        XCTAssertEqual(rec["payload"]?.objectValue?["body"], .string("new"))

        // A login with another password than the vault's is a conflict group: its rows take no Replace or Merge.
        try await seed(store, [login("a.com", "ada", "old")])
        let logins = try model([login("a.com", "ada", "new")], store: store)
        XCTAssertEqual(logins.conflicts.count, 1)
        let vault = try XCTUnwrap(logins.conflicts[0].targetID)
        logins.set(.replace(vault), for: logins.rows[0].id)
        XCTAssertEqual(logins.rows[0].decision, .merge(vault), "the group's pick is carried by its first row")
    }

    /// Sub-plan 07 (5l review): as Windows `check_writable`, an item in a collection shared as view only is never
    /// replaced or merged by an import, also when it became view-only after the review (iPhone and Mac alike).
    func testAViewOnlyItemIsNeverReplacedOrMerged() async throws {
        let store = ReviewMemoryStore()
        let note = { (body: String) in ImportCandidate(title: "Alarm code", kind: .note(NoteFields(notes: body))) }
        try await seed(store, [note("4321")])
        let noteID = try XCTUnwrap(store.snapshot.itemRecords.first {
            $0.value.objectValue?["record"]?.objectValue?["title"] == .string("Alarm code")
        }?.key)
        let made = try CollectionCatalog.create(name: "Family", in: store.snapshot, now: 1_800_000_000)
        try store.commit(made.change)
        let moved = try XCTUnwrap(try CollectionCatalog.setMemberships(itemID: noteID, kind: "note", to: [made.id], in: store.snapshot))
        try store.commit(moved)
        let reviewed = try model([note("9999")], store: store)
        XCTAssertEqual(reviewed.rows[0].status, .conflict)
        XCTAssertFalse(reviewed.rows[0].readOnly)
        reviewed.set(.replace(noteID), for: reviewed.rows[0].id)
        XCTAssertEqual(reviewed.rows[0].decision, .replace(noteID))
        // Another of this person's devices is a member of a view-only share of Family (a share link).
        var snap = store.snapshot
        snap.records[CollectionStates.linkPrefix + made.id] =
            CollectionStates.wrapper(CollectionStates.link(collectionID: made.id, mode: "read", role: "member"))
        store.snapshot = snap
        let commits = store.commits
        do {
            _ = try await reviewed.commit(to: store)
            XCTFail("a view-only item was replaced")
        } catch {
            XCTAssertEqual(error as? ImportReviewError, .readOnly)
        }
        XCTAssertEqual(store.commits, commits)
        XCTAssertEqual(ImportReviewError.readOnly.message,
                       "This item is in a collection shared with you as view only, so it can't be changed on this device.")
        // Reviewed now: Skip and Keep both only.
        let again = try model([note("9999")], store: store)
        XCTAssertTrue(again.rows[0].readOnly)
        again.set(.replace(noteID), for: again.rows[0].id)
        again.set(.merge(noteID), for: again.rows[0].id)
        XCTAssertEqual(again.rows[0].decision, .skip)
        again.set(.keepBoth, for: again.rows[0].id)
        XCTAssertEqual(again.rows[0].decision, .keepBoth)
    }

    func testFreePlanMarksRowsBeyondSlotsLimited() async throws {
        let store = ReviewMemoryStore()
        let m = try model((1...5).map { login("site\($0).com") }, store: store, freeSlots: 2)
        XCTAssertEqual(m.rows.map(\.status), [.new, .new, .limited, .limited, .limited])
        XCTAssertEqual(m.rows[2].stateLabel, "Needs Pro")
        XCTAssertEqual(m.limitNote, "2 will be imported on the free plan; 3 need Pro")
        XCTAssertTrue(m.summary.contains("2 will be imported on the free plan; 3 need Pro"))
        // Skipping a row frees its slot for the next one.
        m.set(.skip, for: m.rows[0].id)
        XCTAssertEqual(m.rows.map(\.status), [.new, .new, .new, .limited, .limited])
        m.set(.create, for: m.rows[0].id)
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 2, updated: 0, skipped: 0, limited: 3))
        XCTAssertEqual(records(store, ns: .entry).count, 2)

        XCTAssertEqual(try model([login("x.com")], store: ReviewMemoryStore(), freeSlots: 3).limitNote,
                       "3 free slots left on the free plan")
        XCTAssertEqual(try model([login("x.com")], store: ReviewMemoryStore(), freeSlots: 1).limitNote,
                       "1 free slot left on the free plan")
        XCTAssertEqual(try model([login("x.com")], store: ReviewMemoryStore(), freeSlots: nil).limitNote, "")
        XCTAssertNil(ImportReviewModel.freeSlots(snapshot: store.snapshot, isPro: true))
        XCTAssertEqual(ImportReviewModel.freeSlots(snapshot: store.snapshot, isPro: false), ItemLimit.freeItems - 2)
    }

    /// Review focus 3: a 2,000-row file with duplicates on the free plan creates only the free slots left and
    /// a second run creates nothing.
    func testLargeFreeImportWithDuplicates() async throws {
        let store = ReviewMemoryStore()
        let rows = (0..<2000).map { login("site\($0 % 1500).com") }
        let first = try model(rows, store: store, freeSlots: ImportReviewModel.freeSlots(snapshot: store.snapshot, isPro: false))
        XCTAssertEqual(first.rows.filter { $0.status == .limited }.count, 1500 - ItemLimit.freeItems)
        XCTAssertEqual(first.rows.filter { $0.status == .duplicate }.count, 500)
        let outcome = try await first.commit(to: store)
        XCTAssertEqual(outcome.created, ItemLimit.freeItems)
        XCTAssertEqual(outcome.limited, 1500 - ItemLimit.freeItems)
        let second = try model(rows, store: store, freeSlots: ImportReviewModel.freeSlots(snapshot: store.snapshot, isPro: false))
        let again = try await second.commit(to: store)
        XCTAssertEqual(again.created, 0)
        XCTAssertEqual(records(store, ns: .entry).count, ItemLimit.freeItems)
    }

    /// Owner decision 2026-11-19, B: a CSV at the import cap (20,000 logins) is planned and applied in one commit. The
    /// time is printed; the target is under 60 s, and a per-row scan of the vault (minutes) fails the guard.
    func testCSVAtTheImportCapPlansAndApplies() async throws {
        let lines = (0..<ImportSource.maxRecords).map { "n\($0),https://h\($0).example.com,user\($0),p\($0)\n" }.joined()
        let result = try ImportSource.candidates(from: Data(("name,url,username,password\n" + lines).utf8), format: .chrome)
        XCTAssertEqual(result.candidates.count, ImportSource.maxRecords)
        let store = ReviewMemoryStore()
        let start = Date()
        let m = ImportReviewModel(result: result, snapshot: try store.load(), freeSlots: nil, now: { [now] in now },
                                  random: SystemRandomSource())
        let planned = Date().timeIntervalSince(start)
        let outcome = try await m.commit(to: store)
        let total = Date().timeIntervalSince(start)
        print("Import of \(ImportSource.maxRecords) CSV rows: plan \(planned) s, plan and apply \(total) s")
        XCTAssertEqual(outcome, ImportOutcome(created: ImportSource.maxRecords, updated: 0, skipped: 0, limited: 0))
        XCTAssertEqual(records(store, ns: .entry).count, ImportSource.maxRecords)
        XCTAssertEqual(store.commits, 1)
        XCTAssertLessThan(total, 120, "plan and apply took \(total) s (target under 60 s)")
    }

    /// The login index the apply builds once (instead of a vault scan per row) still refuses a login added since the
    /// review (same origin, another page).
    func testALoginAddedSinceTheReviewIsStillRefused() async throws {
        let store = ReviewMemoryStore()
        let reviewed = try model([login("b.com"), login("a.com")], store: store)
        XCTAssertEqual(reviewed.rows.map(\.decision), [.create, .create])
        try await seed(store, [ImportCandidate(title: "a.com", kind: .login(LoginFields(url: "https://a.com/other",
                                                                                     username: "ada", password: "pw",
                                                                                     notes: "", otpauth: nil)))])
        let commits = store.commits
        do {
            _ = try await reviewed.commit(to: store)
            XCTFail("a login added since the review was created again")
        } catch {
            XCTAssertEqual(error as? ImportReviewError, .targetChanged)
        }
        XCTAssertEqual(store.commits, commits)
        XCTAssertEqual(records(store, ns: .entry).count, 1)
    }

    func testFreePlanTOTPBecomesHiddenField() async throws {
        let store = ReviewMemoryStore()
        var note = ImportCandidate(title: "Server", kind: .note(NoteFields(notes: "body")))
        note.totp = otp
        let m = try model([login("a.com", otp: otp), note], store: store, freeSlots: 4)
        XCTAssertTrue(m.issues.contains("2FA codes need LocalGateKeys Pro: 1 key kept as hidden custom fields."))
        _ = try await m.commit(to: store)
        let web = try XCTUnwrap(records(store, ns: .entry).first)
        XCTAssertTrue(web["totp"] == nil || web["totp"] == .null)
        XCTAssertEqual(web["custom_fields"], .array([.object(["name": .string("Two-factor key (needs Pro)"),
                                                              "value": .string(otp), "hidden": .bool(true)])]))
        let saved = try XCTUnwrap(records(store, ns: .item).first)
        XCTAssertEqual(saved["payload"]?.objectValue?["fields"],
                       .array([.object(["name": .string("One-time password (otpauth)"), "value": .string(otp),
                                        "hidden": .bool(true)])]))

        let pro = ReviewMemoryStore()
        _ = try await model([login("a.com", otp: otp)], store: pro, freeSlots: nil).commit(to: pro)
        let proWeb = try XCTUnwrap(records(pro, ns: .entry).first)
        XCTAssertEqual(proWeb["totp"]?.objectValue?["secret"], .string("JBSWY3DPEHPK3PXP"))
        XCTAssertTrue(proWeb["custom_fields"] == nil || proWeb["custom_fields"] == .array([]))
    }

    /// Ruling B (owner decision 2026-11-19, C): on the free plan a login whose key cannot be kept as a hidden field
    /// (50 custom fields already, or a link longer than a field holds) keeps its key as it came, with no cut-off field.
    func testFreePlanKeepsATwoFactorKeyWithNoRoomAsItIs() async throws {
        // A short label (the parser allows 1,024 characters); the padding makes the link longer than a field holds.
        let long = "otpauth://totp/Long?secret=JBSWY3DPEHPK3PXP&pad=" + String(repeating: "a", count: 4100)
        var full = login("full.com", otp: otp)
        full.customFields = (0..<50).map { ImportCustomField(name: "Field \($0)", value: "v", hidden: false) }
        let store = ReviewMemoryStore()
        let m = try model([login("long.com", otp: long), full], store: store, freeSlots: 4)
        XCTAssertEqual(m.rows[0].draft.totp, long)
        XCTAssertTrue(m.rows[0].draft.customFields.isEmpty, "\(m.rows[0].draft.customFields.map(\.name))")
        XCTAssertEqual(m.rows[1].draft.totp, otp)
        XCTAssertEqual(m.rows[1].draft.customFields.count, 50)
        XCTAssertFalse(m.issues.contains { $0.hasPrefix("2FA codes need LocalGateKeys Pro") }, "\(m.issues)")
        _ = try await m.commit(to: store)
        let saved = records(store, ns: .entry)
        XCTAssertEqual(saved.count, 2)
        for rec in saved {
            XCTAssertEqual(rec["totp"]?.objectValue?["secret"], .string("JBSWY3DPEHPK3PXP"))
        }
    }

    func testReimportCreatesNothing() async throws {
        let store = ReviewMemoryStore()
        let card = ImportCandidate(title: "Visa", kind: .card(CardFields(notes: "", values: [
            "cardholder": "Ada", "number": "4111111111111111", "expiry": "12/2030"])),
            customFields: [ImportCustomField(name: "Bank", value: "Example", hidden: false)])
        let identity = ImportCandidate(title: "Me", kind: .identity(IdentityFields(notes: "", values: [
            "name": "Ada Lovelace", "email": "ada@example.com"])))
        let batch: [ImportCandidate] = [
            login("a.com"), login("b.com", "bob", "one"), login("b.com", "bob", "two"),
            ImportCandidate(title: "Note", kind: .note(NoteFields(notes: "hello")), folder: "Work/Sub"),
            card, identity,
        ]
        let first = try await model(batch, store: store).commit(to: store)
        // 2 logins (b.com keeps the first password, the second goes to its history), the note, the card, its extra
        // details note, the identity.
        XCTAssertEqual(first, ImportOutcome(created: 6, updated: 0, skipped: 1, limited: 0))
        let bob = try XCTUnwrap(records(store, ns: .entry).first { $0["username"] == .string("bob") })
        XCTAssertEqual(bob["password"], .string("one"))
        XCTAssertEqual(bob["password_history"]?.arrayValue?.compactMap { $0.objectValue?["password"] }, [.string("two")])
        let count = store.snapshot.records.count
        let second = try model(batch, store: store)
        XCTAssertTrue(second.rows.allSatisfy { $0.decision == .skip }, "\(second.rows.map(\.decision))")
        let outcome = try await second.commit(to: store)
        XCTAssertEqual(outcome.created + outcome.updated, 0)
        XCTAssertEqual(store.snapshot.records.count, count)
        XCTAssertEqual(store.commits, 1)
        let note = try XCTUnwrap(records(store, ns: .item).first { $0["title"] == .string("Note") })
        XCTAssertEqual(note["tags"], .array([.string("Work / Sub")]), "the folder becomes a tag, as on Windows")
    }

    /// `make` works the rows out off the main actor: the same review as the synchronous init.
    func testMakeMatchesTheSynchronousReview() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com")])
        let result = LGKCore.ImportResult(candidates: [login("a.com"), login("b.com", password: "1"), login("b.com", password: "2"),
                                                       login("c.com", otp: otp)],
                                          skipped: [ImportSkip(row: 9, message: "Row 9: skipped.")])
        let snap = try store.load()
        let sync = ImportReviewModel(result: result, snapshot: snap, freeSlots: 5, now: { [now] in now }, random: SystemRandomSource())
        let made = await ImportReviewModel.make(result: result, snapshot: snap, freeSlots: 5, now: { [now] in now },
                                                random: SystemRandomSource())
        XCTAssertEqual(made.rows.map(\.status), sync.rows.map(\.status))
        XCTAssertEqual(made.rows.map(\.decision), sync.rows.map(\.decision))
        XCTAssertEqual(made.rows.map(\.sourceRow), sync.rows.map(\.sourceRow))
        XCTAssertEqual(made.conflicts.map(\.options.count), sync.conflicts.map(\.options.count))
        XCTAssertEqual(made.issues, sync.issues)
        XCTAssertEqual(made.usedPlaces, sync.usedPlaces)
        let outcome = try await made.commit(to: store)
        XCTAssertEqual(store.commits, 2)
        XCTAssertGreaterThan(outcome.created, 0)
    }

    func testCommitGoesThroughPublishingStore() async throws {
        let base = ReviewMemoryStore()
        let log = CommitLog()
        let store = PublishingItemStore(base: base, onCommit: { log.add($0) })
        let m = ImportReviewModel(result: LGKCore.ImportResult(candidates: [login("a.com")]), snapshot: try store.load(),
                                  freeSlots: nil, now: { [now] in now }, random: SystemRandomSource())
        _ = try await m.commit(to: store)
        XCTAssertEqual(log.all, [false])
        XCTAssertEqual(base.commits, 1)
        // Nothing to write: no commit, no republish.
        let again = ImportReviewModel(result: LGKCore.ImportResult(candidates: [login("a.com")]), snapshot: try store.load(),
                                      freeSlots: nil, now: { [now] in now }, random: SystemRandomSource())
        _ = try await again.commit(to: store)
        XCTAssertEqual(log.all, [false])
    }

    /// Windows `import_workflow.py`: 20 URLs (the rest kept as "Other website or app" fields), 20 tags,
    /// 512-character titles.
    func testSaveTimeCapsLikeWindows() async throws {
        let store = ReviewMemoryStore()
        let urls = (1...25).map { "https://host\($0).example.com/" }
        let candidate = ImportCandidate(title: String(repeating: "t", count: 600),
                                        kind: .login(LoginFields(url: urls[0], username: "ada", password: "pw", notes: "",
                                                                 otpauth: nil)),
                                        urls: urls, tags: (1...25).map { "tag\($0)" } + [String(repeating: "x", count: 50)])
        _ = try await model([candidate], store: store).commit(to: store)
        let rec = try XCTUnwrap(records(store, ns: .entry).first)
        XCTAssertEqual(rec["label"]?.stringValue?.count, 512)
        XCTAssertEqual(rec["tags"]?.arrayValue?.count, 20)
        XCTAssertEqual(rec["tags"]?.arrayValue?.last, .string("tag20"))
        let rows = try XCTUnwrap(rec["scope"]?.objectValue?["urls"]?.arrayValue)
        XCTAssertEqual(rows.count, 20)
        let others = rec["custom_fields"]?.arrayValue ?? []
        XCTAssertEqual(others.count, 5)
        XCTAssertEqual(others.first, .object(["name": .string("Other website or app"),
                                              "value": .string("https://host21.example.com"), "hidden": .bool(false)]))
    }

    func testSkippedSourceRowsAreShown() throws {
        let m = try model([login("a.com")], skipped: [ImportSkip(row: 3, message: "Row 3: no data; skipped.")],
                          store: ReviewMemoryStore())
        XCTAssertEqual(m.rows.last?.status, .skipped("Row 3: no data; skipped."))
        m.set(.create, for: m.rows[1].id)
        XCTAssertEqual(m.rows[1].decision, .skip)
    }

    func testPasswordMessagesNameTheFormat() {
        XCTAssertEqual(ImportReviewModel.passwordPrompt(for: .keePassKDBX),
                       "KeePass 2 database (.kdbx) is encrypted.\nEnter the password that opens it (it is used once and not stored):")
        XCTAssertEqual(ImportReviewModel.message(for: .needsPassword, format: .bitwardenEncrypted),
                       "Bitwarden password-protected JSON is encrypted.\nEnter the password that opens it (it is used once and not stored):")
        XCTAssertEqual(ImportReviewModel.message(for: .wrongPassword, format: .bitwardenEncrypted),
                       ImportError.wrongPassword.message)
        XCTAssertTrue(ImportReviewModel.asksPasswordAgain(.wrongPasswordOrKeyFile("Wrong.")))
        XCTAssertFalse(ImportReviewModel.asksPasswordAgain(.tooLarge))
        XCTAssertEqual(ImportReviewModel.formatLabel(.chrome), "Chrome / Edge / Brave passwords CSV")
    }

    // MARK: import conflicts (spec 2026-11-21-import-conflicts)

    /// A login of "ada" changed at `modified` (Unix seconds) in the source.
    private func dated(_ host: String, _ password: String, _ modified: Int64?, notes: String = "") -> ImportCandidate {
        ImportCandidate(title: host, kind: .login(LoginFields(url: "https://\(host)/login", username: "ada", password: password,
                                                              notes: notes, otpauth: nil)),
                        modified: modified)
    }

    private func entry(_ store: ReviewMemoryStore, _ host: String) throws -> (String, [String: JSONValue]) {
        let found = store.snapshot.itemRecords.compactMap { (id, w) -> (String, [String: JSONValue])? in
            guard case .object(let o) = w, o["ns"] == .string(Namespace.entry.rawValue),
                  case .object(let r)? = o["record"],
                  r["scope"]?.objectValue?["origin"]?.stringValue == "https://\(host)" else { return nil }
            return (id, r)
        }
        XCTAssertEqual(found.count, 1, "one login for \(host)")
        return try XCTUnwrap(found.first)
    }

    private func history(_ r: [String: JSONValue]) -> [String] {
        (r["password_history"]?.arrayValue ?? []).compactMap { $0.objectValue?["password"]?.stringValue }
    }

    /// Two rows of the file, same site and username, different passwords: one group, the newest pre-selected; Keep
    /// this one creates one login and the older password goes to its history.
    func testInFileConflictKeepsTheNewestAndSavesTheOther() async throws {
        let store = ReviewMemoryStore()
        let m = try model([dated("c.com", "older", 1_700_000_100), dated("c.com", "newer", 1_700_000_200)], store: store)
        m.format = .bitwarden
        XCTAssertEqual(m.conflicts.count, 1)
        let g = m.conflicts[0]
        XCTAssertEqual(g.options.map(\.password), ["newer", "older"])
        XCTAssertEqual(g.options[0].date, 1_700_000_200)
        XCTAssertEqual(g.decision, .pick(0))
        XCTAssertFalse(g.hasVault)
        XCTAssertEqual(g.places, 2)
        XCTAssertEqual(m.rows.map(\.decision), [.skip, .create], "the row with the newest password carries the login")
        XCTAssertEqual(m.sources(of: g.options[0]), "Bitwarden")
        m.setConflict(.skip, for: g.id)
        XCTAssertEqual(m.conflicts[0].decision, .pick(0), "Skip needs a vault login")
        XCTAssertEqual(store.commits, 0, "nothing is written before Import")
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 1, updated: 0, skipped: 1, limited: 0))
        let (_, rec) = try entry(store, "c.com")
        XCTAssertEqual(rec["password"], .string("newer"))
        XCTAssertEqual(history(rec), ["older"])
        XCTAssertEqual(rec["tags"], .array([.string("from-bitwarden")]))
        XCTAssertEqual(m.pickSummary, ImportPickSummary(logins: 1, saved: 1))
        let report = ImportUndo.report(m.journal, committed: store.snapshot, skipped: m.skipReasons,
                                       now: 1_800_000_000, picked: m.pickSummary)
        XCTAssertEqual(report.picked, ImportPickSummary(logins: 1, saved: 1))
        XCTAssertEqual(ImportReport.pickedLine(ImportPickSummary(logins: 2, saved: 3)),
                       "2 logins: kept the password you chose, 3 other passwords saved in history")
        XCTAssertNil(ImportReport.pickedLine(ImportPickSummary()))
    }

    /// No dates in the export: the first row in file order is the default, and the line says so.
    func testUndatedConflictDefaultsToTheFirstRow() throws {
        let m = try model([login("c.com", "ada", "first"), login("c.com", "ada", "second"), login("c.com", "ada", "first")],
                          store: ReviewMemoryStore())
        let g = try XCTUnwrap(m.conflicts.first)
        XCTAssertEqual(g.options.map(\.password), ["first", "second"])
        XCTAssertEqual(g.options[0].rowIDs, [0, 2], "rows with the same password are one option")
        XCTAssertNil(g.options[0].date)
        XCTAssertEqual(m.optionLine(g.options[0]), "Import file · no date in export")
        XCTAssertEqual(ImportReviewModel.masked("correct horse"), "•••••••• orse")
        XCTAssertEqual(ImportReviewModel.masked("abcd"), "••••••••", "a short password is not shown in part")
    }

    /// The vault's login and an import row: the newest wins, an undated row or a tie keeps the vault's password.
    func testVaultTieBreakAndNewerRow() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com", "ada", "vault")])   // created at `now` (1,800,000,000)
        let undated = try model([login("a.com", "ada", "file")], store: store)
        XCTAssertEqual(undated.conflicts.first?.options.map(\.fromVault), [true, false])
        XCTAssertEqual(undated.conflicts.first?.places, 2)
        let tie = try model([dated("a.com", "file", 1_800_000_000)], store: store)
        XCTAssertEqual(tie.conflicts.first?.options.first?.password, "vault", "a tie keeps the vault's password")
        let vaultOption = try XCTUnwrap(tie.conflicts.first?.options.first)
        XCTAssertEqual(tie.sources(of: vaultOption), "Your vault")
        let newer = try model([dated("a.com", "file", 1_900_000_000)], store: store)
        XCTAssertEqual(newer.conflicts.first?.options.first?.password, "file")
    }

    /// Keep this one on a vault login: the picked password becomes current, every other password goes to the history
    /// (newest-dated first, the oldest dropped past 5), and the login's username and notes stay.
    func testPickUpdatesTheVaultLoginAndKeepsFivePasswordsInHistory() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [dated("a.com", "v0", nil, notes: "keep me")])
        var snap = store.snapshot
        let (id, stored) = try entry(store, "a.com")
        var withHistory = stored
        withHistory["password_history"] = .array((1...4).map {
            JSONValue.object(["password": .string("h\($0)"), "changed_at": .int(1_700_000_000 - Int64($0))])
        })
        XCTAssertNotNil(ImportReviewModel.put(withHistory, ns: .entry, into: &snap))
        store.snapshot = snap
        let m = try model([dated("a.com", "n1", 1_900_000_100, notes: "imported"), dated("a.com", "n2", 1_900_000_000)],
                          store: store)
        m.format = .keePassKDBX
        let g = try XCTUnwrap(m.conflicts.first)
        XCTAssertEqual(g.targetID, id)
        XCTAssertEqual(g.options.map(\.password), ["n1", "n2", "v0"])
        XCTAssertEqual(m.rows.map(\.decision), [.merge(id), .skip])
        let commits = store.commits
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 0, updated: 1, skipped: 1, limited: 0))
        XCTAssertEqual(store.commits, commits + 1)
        let (_, rec) = try entry(store, "a.com")
        XCTAssertEqual(rec["password"], .string("n1"))
        XCTAssertEqual(history(rec), ["n2", "v0", "h1", "h2", "h3"])
        XCTAssertEqual(rec["notes"], .string("keep me"))
        XCTAssertEqual(rec["username"], .string("ada"))
        XCTAssertEqual(rec["tags"], .array([.string("from-keepass")]))
        XCTAssertEqual(m.pickSummary, ImportPickSummary(logins: 1, saved: 2))

        // The same file again: every password is already here, so nothing changes.
        let again = try model([dated("a.com", "n1", 1_900_000_100), dated("a.com", "n2", 1_900_000_000)], store: store)
        XCTAssertTrue(again.conflicts.isEmpty)
        XCTAssertTrue(again.rows.allSatisfy { $0.decision == .skip })
    }

    private func createdAt(_ r: [String: JSONValue]) -> Int64? {
        if case .int(let t)? = r["created_at"] { return t }
        return nil
    }

    /// Rule 10: a login imported from manager A keeps A's date (not the import time), so a newer password from
    /// manager B is the default pick, and the login then takes B's date.
    func testSecondImportWithANewerPasswordBeatsTheFirstImport() async throws {
        let store = ReviewMemoryStore()
        let day: Int64 = 86_400, at: Int64 = 1_800_000_000
        let first = try model([dated("a.com", "a-pw", at - 30 * day)], store: store)
        first.format = .bitwarden
        _ = try await first.commit(to: store)
        XCTAssertEqual(createdAt(try entry(store, "a.com").1), at - 30 * day, "created_at is the row's date")
        let m = try model([dated("a.com", "b-pw", at - 5 * day)], store: store)
        m.format = .onePassword1PUX
        let g = try XCTUnwrap(m.conflicts.first)
        XCTAssertNotNil(g.targetID)
        XCTAssertEqual(g.options.map(\.password), ["b-pw", "a-pw"])
        XCTAssertEqual(g.decision, .pick(0))
        _ = try await m.commit(to: store)
        let (_, rec) = try entry(store, "a.com")
        XCTAssertEqual(rec["password"], .string("b-pw"))
        XCTAssertEqual(history(rec), ["a-pw"])
        XCTAssertEqual(createdAt(rec), at - 5 * day)
    }

    /// The reverse: B's password is older, so the vault's (A's) password is kept and its created_at stays.
    func testSecondImportWithAnOlderPasswordKeepsTheFirstImport() async throws {
        let store = ReviewMemoryStore()
        let day: Int64 = 86_400, at: Int64 = 1_800_000_000
        let first = try model([dated("a.com", "a-pw", at - 5 * day)], store: store)
        first.format = .bitwarden
        _ = try await first.commit(to: store)
        let m = try model([dated("a.com", "b-pw", at - 30 * day)], store: store)
        m.format = .onePassword1PUX
        let g = try XCTUnwrap(m.conflicts.first)
        XCTAssertEqual(g.options.map(\.fromVault), [true, false])
        XCTAssertEqual(g.decision, .pick(0))
        _ = try await m.commit(to: store)
        let (_, rec) = try entry(store, "a.com")
        XCTAssertEqual(rec["password"], .string("a-pw"))
        XCTAssertEqual(history(rec), ["b-pw"])
        XCTAssertEqual(createdAt(rec), at - 5 * day)
        XCTAssertEqual(ImportReviewModel.sourceCreatedAt(at + day, now: at), at, "never in the future")
        XCTAssertEqual(ImportReviewModel.sourceCreatedAt(nil, now: at), at)
    }

    /// A pick refuses a vault login changed since the review, like Replace.
    func testPickRefusesAVaultLoginChangedSinceTheReview() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com", "ada", "vault")])
        let m = try model([dated("a.com", "file", 1_900_000_000)], store: store)
        var snap = store.snapshot
        var (_, rec) = try entry(store, "a.com")
        rec["notes"] = .string("edited elsewhere")
        XCTAssertNotNil(ImportReviewModel.put(rec, ns: .entry, into: &snap))
        store.snapshot = snap
        do {
            _ = try await m.commit(to: store)
            XCTFail("a changed vault login was updated")
        } catch {
            XCTAssertEqual(error as? ImportReviewError, .targetRevisionChanged)
        }
    }

    /// Keep both is today's behaviour: the vault is untouched and the other password becomes a secure-note copy; in
    /// the file, the first row is added and the other is copied.
    func testKeepBothKeepsTodaysNoteCopies() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com", "ada", "vault")])
        let (_, before) = try entry(store, "a.com")
        let m = try model([login("a.com", "ada", "file"), login("b.com", "bob", "one"), login("b.com", "bob", "two")],
                          store: store)
        XCTAssertEqual(m.conflicts.count, 2)
        for g in m.conflicts { m.setConflict(.keepBoth, for: g.id) }
        XCTAssertEqual(m.rows.map(\.decision), [.keepBoth, .create, .keepBoth])
        XCTAssertTrue(m.conflicts.allSatisfy(\.decided))
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 3, updated: 0, skipped: 0, limited: 0))
        XCTAssertEqual(try entry(store, "a.com").1, before, "the vault login is untouched")
        let copies = records(store, ns: .item).compactMap { $0["title"]?.stringValue }.sorted()
        XCTAssertEqual(copies, ["a.com (imported copy)", "b.com (imported copy)"])
        XCTAssertEqual(try entry(store, "b.com").1["password"], .string("one"))

        // Use newest for all puts every group back to its default pick.
        let reset = try model([login("c.com", "ada", "x"), login("c.com", "ada", "y")], store: store)
        reset.setConflict(.keepBoth, for: 0)
        reset.useNewestForAll()
        XCTAssertEqual(reset.conflicts[0].decision, .pick(0))
        XCTAssertEqual(reset.rows.map(\.decision), [.create, .skip])
    }

    /// Skip (vault logins only): the vault is untouched and the import rows are dropped.
    func testSkipLeavesTheVaultUntouched() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com", "ada", "vault")])
        let (_, before) = try entry(store, "a.com")
        let commits = store.commits
        let m = try model([dated("a.com", "file", 1_900_000_000), dated("a.com", "other", 1_900_000_001)], store: store)
        m.setConflict(.skip, for: 0)
        XCTAssertEqual(m.conflicts[0].decision, .skip)
        XCTAssertTrue(m.rows.allSatisfy { $0.decision == .skip })
        let outcome = try await m.commit(to: store)
        XCTAssertEqual(outcome, ImportOutcome(created: 0, updated: 0, skipped: 2, limited: 0))
        XCTAssertEqual(store.commits, commits)
        XCTAssertEqual(try entry(store, "a.com").1, before)
    }

    /// Rule 6: a `from-<slug>` tag on what the import writes, never past the 20-tag cap and never failing.
    func testSourceTagIsAddedAndCappedSafely() async throws {
        let store = ReviewMemoryStore()
        var full = login("full.com")
        full.tags = (1...25).map { "tag\($0)" }
        let note = ImportCandidate(title: "Note", kind: .note(NoteFields(notes: "hello")))
        let m = try model([login("a.com"), full, note], store: store)
        m.format = .edge
        _ = try await m.commit(to: store)
        XCTAssertEqual(try entry(store, "a.com").1["tags"], .array([.string("from-chrome")]))
        let fullTags = try XCTUnwrap(try entry(store, "full.com").1["tags"]?.arrayValue)
        XCTAssertEqual(fullTags.count, 20)
        XCTAssertFalse(fullTags.contains(.string("from-chrome")))
        XCTAssertEqual(records(store, ns: .item).first?["tags"], .array([.string("from-chrome")]))
        XCTAssertEqual(ImportReviewModel.adding("from-csv", to: ["from-csv"]), ["from-csv"])
        XCTAssertEqual(ImportReviewModel.sourceSlug(.cxf), "apple-passwords")
        XCTAssertEqual(ImportReviewModel.sourceSlug(.onePassword1PUX), "1password")
        // Without a format (a phone backup, a scan) no tag is added.
        let plain = ReviewMemoryStore()
        _ = try await model([login("b.com")], store: plain).commit(to: plain)
        XCTAssertEqual(try entry(plain, "b.com").1["tags"], .array([]))
    }

    /// Rule 7: undo gives a picked vault login its earlier version back, history included.
    func testUndoRestoresAPickUpdate() async throws {
        let store = ReviewMemoryStore()
        try await seed(store, [login("a.com", "ada", "vault")])
        let (id, before) = try entry(store, "a.com")
        let m = try model([dated("a.com", "file", 1_900_000_000)], store: store)
        _ = try await m.commit(to: store)
        XCTAssertEqual(try entry(store, "a.com").1["password"], .string("file"))
        let journal = try XCTUnwrap(m.journal)
        XCTAssertNotNil(journal.replaced[id])
        let undone = ImportUndo.undo(journal, store: store, now: 1_800_000_100, moveToTrash: { $0 })
        XCTAssertEqual(undone.restored, 1)
        let (_, after) = try entry(store, "a.com")
        XCTAssertEqual(after["password"], .string("vault"))
        XCTAssertEqual(history(after), history(before))
    }

    /// A Bitwarden CSV export is read by the Bitwarden reader but is not called "Bitwarden JSON" (as Android).
    func testBitwardenCSVIsLabelledCSV() {
        let csv = Data("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n".utf8)
        XCTAssertEqual(ImportReviewModel.formatLabel(.bitwarden, data: csv), "Bitwarden CSV")
        XCTAssertEqual(ImportReviewModel.formatLabel(.bitwarden, data: Data("  {\"items\":[]}".utf8)), "Bitwarden JSON")
        XCTAssertEqual(ImportReviewModel.formatLabel(.chrome, data: csv), ImportReviewModel.formatLabel(.chrome))
    }

    /// 20,000 rows (the import cap) build their review quickly enough to run on the main actor.
    func testTwentyThousandRowsReviewTime() throws {
        let store = ReviewMemoryStore()
        let rows = (0..<20_000).map { login("r\($0).example", "user\($0)", "demo-pw-\($0)") }
        var t = Date()
        let (norm, _) = ImportReviewModel.normalise(rows)
        print("LGK-PERF normalise \(Date().timeIntervalSince(t))"); t = Date()
        var r2 = norm
        ImportReviewModel.classify(&r2, against: try store.load())
        print("LGK-PERF classify \(Date().timeIntervalSince(t))"); t = Date()
        _ = ImportReviewModel.groupConflicts(&r2)
        print("LGK-PERF groupConflicts \(Date().timeIntervalSince(t))"); t = Date()
        let m = try model(rows, store: store)
        let total = Date().timeIntervalSince(t)
        print("LGK-PERF model \(total)")
        XCTAssertEqual(m.rows.count, 20_000)
        // The targets (5 s, 2 s) are logged above; the asserted bounds are wide so a loaded or coverage build does not
        // fail, while a quadratic regression (minutes) still does.
        XCTAssertLessThan(total, 30, "20,000 rows review took \(total) s (target under 5 s)")
        t = Date()
        m.setAll { _ in .skip }
        let all = Date().timeIntervalSince(t)
        print("LGK-PERF setAll \(all)")
        XCTAssertTrue(m.rows.allSatisfy { $0.decision == .skip })
        XCTAssertLessThan(all, 15, "Change all on 20,000 rows took \(all) s (target under 2 s)")
    }
}
