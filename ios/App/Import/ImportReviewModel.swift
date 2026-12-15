import Combine
import Foundation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// What the user chose for one import row (Windows `import_workflow.DECISIONS`: `add` is `create`).
enum ImportDecision: Hashable, Sendable {
    case create
    case skip
    /// Overwrite the existing item's title, password and details.
    case replace(String)
    /// Take the password and details, keep the existing item's title.
    case merge(String)
    /// Keep a secure-note copy beside the existing account (Windows `keep_both`).
    case keepBoth
}

enum ImportRowStatus: Equatable, Sendable {
    case new
    /// The same data is already in the vault, or a repeat inside the import.
    case duplicate
    /// The vault has this account or item with different data.
    case conflict
    /// No free place left on the free plan: the row is imported and waits for Pro (contract 2026-12-01), or, where no
    /// waiting list is wired (the 2FA scan), it is not imported ("Needs Pro"). The name is kept from before.
    case limited
    /// The source row could not be imported; the reason is the Windows message.
    case skipped(String)
}

/// One record as it will be saved: an `ImportCandidate` normalised the Windows way (`ImportedRecord` after
/// `normalise_records`).
struct ImportDraft: Sendable, Equatable {
    enum Kind: String, Sendable { case login, note, card, identity, passkey }
    var kind: Kind
    var title = ""
    var username = ""
    var password = ""
    var notes = ""
    var totp = ""
    /// The source's addresses, as given.
    var urls: [String] = []
    var customFields: [ImportCustomField] = []
    var tags: [String] = []
    var folder = ""
    var favourite = false
    var identity: [String: String] = [:]
    var card: [String: String] = [:]
    var passkey: PasskeyFields?
    /// When the source last changed the record (Unix seconds), nil when the export has no date.
    var modified: Int64?
}

/// What the person chose for one login with different passwords (spec 2026-11-21-import-conflicts, rule 5).
enum ImportConflictDecision: Hashable, Sendable {
    /// Keep the option with this id as the password; the other passwords go to its history.
    case pick(Int)
    /// Today's per-row behaviour: the vault is untouched and each other password becomes an "(imported copy)" note.
    case keepBoth
    /// Only with a vault entry: the vault is untouched and the import rows are dropped.
    case skip
}

/// One distinct password of a conflict group, with where it came from and its date.
struct ImportConflictOption: Identifiable, Sendable, Equatable {
    /// Its position in `ImportConflictGroup.options` (newest first).
    var id: Int
    let password: String
    /// The vault entry's current password.
    var fromVault: Bool
    /// The import rows carrying this password, in file order.
    var rowIDs: [Int]
    /// Unix seconds: the newest date of its rows, or when the vault's password was set; nil when undated.
    var date: Int64?
}

/// Login rows of one review with the same (canonical origin, username) and different passwords, together with the
/// matching vault login if any (spec 2026-11-21-import-conflicts, rules 1-4). One decision covers the whole group.
struct ImportConflictGroup: Identifiable, Sendable {
    let id: Int
    let origin: String
    let username: String
    let title: String
    /// The vault login of the group, nil when the group is only rows of the file.
    let targetID: String?
    /// The vault login as reviewed; a pick refuses a login that changed since.
    let targetRecord: JSONValue?
    /// Newest first (undated last; ties: the vault's, then file order). `options[0]` is the default pick.
    let options: [ImportConflictOption]
    /// Every import row of the group (ids), in file order.
    let rowIDs: [Int]
    var decision: ImportConflictDecision = .pick(0)
    /// The person made a choice for this group (the check mark in the list).
    var decided = false

    var hasVault: Bool { targetID != nil }
    /// The vault plus each row of the file.
    var places: Int { rowIDs.count + (hasVault ? 1 : 0) }
}

/// What the picks of an import did, for the report line (rule 9).
struct ImportPickSummary: Equatable, Sendable {
    /// Logins kept with one password.
    var logins = 0
    /// Older passwords saved in those logins' history.
    var saved = 0
}

struct ImportRow: Identifiable, Sendable {
    let id: Int
    /// 1-based row or item number in the source, for messages.
    let sourceRow: Int
    var draft: ImportDraft
    /// Values a card or identity cannot hold, kept in an "extra details" secure note.
    var extra: ImportDraft?
    /// The login's canonical website origins (the first is the primary one), at most 20.
    var webURLs: [String] = []
    var base: ImportRowStatus = .new
    var decision: ImportDecision = .create
    var targetID: String?
    /// The target record as reviewed; the commit refuses a target that changed since.
    var targetRecord: JSONValue?
    /// Past the free places (see `ImportRowStatus.limited`): the row arrives waiting for Pro.
    var limited = false
    /// The draft as it came, before the free plan's two-factor rule moved a login's key into a hidden field
    /// (`keepTOTPAsFields`): a row that arrives waiting for Pro keeps its key as a two-factor key, as Windows and
    /// the phone do (contract 2026-12-01); nil when the rule changed nothing.
    var keptDraft: ImportDraft?
    /// The target is in a collection shared with this vault as view only (sub-plan 07, 5l review): it is never
    /// replaced or merged, as on Windows (`check_writable`); Skip or Keep both only.
    var readOnly = false
    /// The conflict group this login belongs to (`ImportReviewModel.conflicts`); its decision is set per group, and
    /// the row is not shown on its own.
    var conflictGroup: Int?

    var kind: ImportDraft.Kind { draft.kind }
    var title: String { draft.title }
    var origin: String { webURLs.first ?? "" }
    var username: String { draft.username }
    var hasTOTP: Bool { !draft.totp.isEmpty }
    var status: ImportRowStatus { limited ? .limited : base }
    /// A repeat of an earlier row of the same import (Windows `in_import_duplicate`).
    var inImportDuplicate: Bool { base == .duplicate && targetID == nil }
    var isSkippedSource: Bool { if case .skipped = base { return true } else { return false } }

    /// Windows `ImportRowPlan.state`, as shown in the review list.
    var stateLabel: String {
        if limited { return String(localized: "Needs Pro") }
        switch decision {
        case .create: return String(localized: "Add")
        case .skip: return String(localized: "Skip")
        case .replace: return String(localized: "Replace")
        case .merge: return String(localized: "Merge")
        case .keepBoth: return String(localized: "Keep both")
        }
    }

    /// Live items this row's decision creates, the free-plan slots it needs (Windows `new_items`).
    var newItems: Int {
        let extraCount = extra == nil ? 0 : 1
        switch decision {
        case .skip: return 0
        case .create, .keepBoth: return 1 + (kind == .login ? 0 : extraCount)
        case .replace, .merge: return kind == .login ? 0 : extraCount
        }
    }
}

struct ImportOutcome: Equatable, Sendable {
    var created: Int
    var updated: Int
    var skipped: Int
    /// Rows past the free places: imported and waiting for Pro (contract 2026-12-01) when the review writes a waiting
    /// list, else not imported. The name is kept from before.
    var limited: Int
    /// Items created waiting for Pro (a card's extra details note counts too); 0 when none were written.
    var waiting: Int = 0
}

enum ImportReviewError: Error, Equatable {
    case targetChanged
    case targetRevisionChanged
    case itemLimit
    case invalid(row: Int, String)
    /// A Replace or Merge target is in a collection shared with this vault as view only (also when it became so after
    /// the review).
    case readOnly
    /// 2FA lock: the import brings 2FA secrets, which are sealed while the lock is on, and the codes are locked.
    case totpLocked

    /// The Windows (`import_workflow.py`, `vault.ItemLimitReached`) wording.
    var message: String {
        switch self {
        case .targetChanged: return String(localized: "Import target changed after review")
        case .targetRevisionChanged: return String(localized: "Import target revision changed after review")
        case .itemLimit:
            return String(localized: "The free plan holds up to \(ItemLimit.freeItems) items. Upgrade to LocalGateKeys Pro for unlimited items.")
        case .invalid(let row, let m): return String(localized: "Row \(row): \(m)")
        case .readOnly: return String(localized: "This item is in a collection shared with you as view only, so it can't be changed on this device.")
        case .totpLocked: return TwoFactorLock.lockedMessage
        }
    }
}

/// The review step of an import, shared by the Mac and the iPhone: a port of Windows `import_workflow.py`
/// (`normalise_records`, `classify_rows`, `ImportPlan.set_decision`/`recompute_limits`/`limit_note`,
/// `apply_import_plan`). Rows already in the vault default to Skip, repeats inside the import too, and on the free
/// plan rows beyond the free slots left are "Needs Pro" and imported two-factor keys are kept as hidden custom
/// fields. Logins with the same website and username but different passwords (in the file, or the file and the
/// vault) form a conflict group with one decision: by default the newest password is kept and the others go to
/// its password history (spec 2026-11-21-import-conflicts). `commit` writes the reviewed rows in one store commit,
/// through the store it is given (the app's `PublishingItemStore`).
@MainActor
final class ImportReviewModel: ObservableObject {
    nonisolated static let maxWebURLs = 20
    nonisolated static let maxFields = 50, maxFieldValue = 4096, maxFieldName = 100
    nonisolated static let maxTags = 20, maxTagLength = 40, maxTitle = 512
    nonisolated static let maxNoteBody = 20_000
    nonisolated static let maxDiagnostics = 50
    nonisolated static let historyLimit = 5
    nonisolated static let identityLimits: [String: Int] = [
        "name": 256, "given_name": 128, "middle_name": 128, "family_name": 128, "organization": 256, "company": 256,
        "job_title": 160, "email": 320, "phone": 64, "address": 1024, "address_line1": 256, "address_line2": 256,
        "city": 128, "state": 128, "postal_code": 64, "country": 128, "website": 2048,
    ]
    nonisolated static let identityMaxTotal = 8192

    @Published private(set) var rows: [ImportRow]
    /// Logins with different passwords, one decision each (ids are positions in this list).
    @Published private(set) var conflicts: [ImportConflictGroup] = []
    /// Windows review messages (capped at 50 plus an "...and N more" line).
    private(set) var issues: [String]
    /// `issues` without the free plan's two-factor line, which follows the rows imported usable.
    private var baseIssues: [String] = []
    /// Free slots left on the free plan; nil on Pro.
    let freeSlots: Int?
    /// Where the ids of the items that arrive waiting for Pro are written, before the records (contract 2026-12-01
    /// L9: the list first, so a crash can only leave an item waiting, never make an arrival usable). Nil (the 2FA
    /// scan, and any caller that does not wire it): rows past the free places are not imported, as before.
    var writeWaiting: (@MainActor ([String]) throws -> Void)?
    /// The ids the last commit created waiting for Pro.
    private(set) var waitingIDs: [String] = []
    /// Ids created by the commit running now, in order (`create` appends).
    private var createdIDs: [String] = []
    /// The source's name for the import journal (feature pack §6.1), e.g. "bitwarden".
    var source = ""
    /// The file's format: names the source in conflict options and gives the `from-<slug>` tag of every item the
    /// import creates or updates (rule 6). Nil (a phone backup, a scan) adds no tag.
    var format: ImportFormat?
    /// The journal of the last commit (what it created and replaced), nil when nothing was written.
    private(set) var journal: ImportJournal?
    /// What the picks of the last commit did (the report line).
    private(set) var pickSummary = ImportPickSummary()
    private let now: () -> Date
    private let random: any RandomSource

    convenience init(result: LGKCore.ImportResult, snapshot: StoreSnapshot, freeSlots: Int?, now: @escaping () -> Date = Date.init,
                     random: any RandomSource = SystemRandomSource(), conflictGroups: Bool = true) {
        self.init(prepared: ImportReviewModel.prepare(result: result, snapshot: snapshot, freeSlots: freeSlots, conflictGroups: conflictGroups),
                  snapshot: snapshot, freeSlots: freeSlots, now: now, random: random)
    }

    /// The review of `result` with its rows worked out off the main actor (large files: the rows are normalised,
    /// matched against the vault and grouped there); the model itself is made on the main actor.
    static func make(result: LGKCore.ImportResult, snapshot: StoreSnapshot, freeSlots: Int?,
                     now: @escaping () -> Date = Date.init, random: any RandomSource = SystemRandomSource()) async -> ImportReviewModel {
        let prepared = await Task.detached(priority: .userInitiated) {
            ImportReviewModel.prepare(result: result, snapshot: snapshot, freeSlots: freeSlots, conflictGroups: true)
        }.value
        return ImportReviewModel(prepared: prepared, snapshot: snapshot, freeSlots: freeSlots, now: now, random: random)
    }

    private init(prepared: Prepared, snapshot: StoreSnapshot, freeSlots: Int?, now: @escaping () -> Date,
                 random: any RandomSource) {
        self.freeSlots = freeSlots; self.now = now; self.random = random
        self.usedPlaces = ItemLimit.usableCount(snapshot)
        self.rows = prepared.rows
        self.conflicts = prepared.groups
        self.baseIssues = prepared.issues
        self.issues = prepared.issues
        recomputeLimits()
    }

    /// The review's starting rows, conflict groups and messages (no model state is read).
    struct Prepared: Sendable {
        let rows: [ImportRow]
        let groups: [ImportConflictGroup]
        let issues: [String]
    }

    nonisolated static func prepare(result: LGKCore.ImportResult, snapshot: StoreSnapshot, freeSlots: Int?,
                                    conflictGroups: Bool) -> Prepared {
        var (rows, issues) = normalise(result.candidates)
        if freeSlots != nil { _ = keepTOTPAsFields(&rows) }
        classify(&rows, against: snapshot)
        // `conflictGroups: false` (the 2FA scan, which sets every row itself) keeps the per-row review.
        let (groups, resolved) = conflictGroups ? groupConflicts(&rows) : ([], [])
        issues = cap(issues.filter { !resolved.contains($0) })
        for skip in result.skipped {
            let row = skip.row ?? 0
            rows.append(ImportRow(id: rows.count, sourceRow: row, draft: ImportDraft(kind: .note, title: "Row \(row)"),
                                  base: .skipped(skip.message), decision: .skip))
        }
        return Prepared(rows: rows, groups: groups, issues: cap(result.skipped.map(\.message)) + issues)
    }

    /// Usable items in the vault when the review opened (the free plan's "{used} of {limit}" header).
    let usedPlaces: Int

    /// Rows past the free places are imported and wait for Pro (a waiting list is wired).
    var importsWaiting: Bool { writeWaiting != nil }

    /// Free slots left on the free plan (Windows `free_item_slots`); nil on Pro. Items waiting for Pro do not count
    /// (contract 2026-12-01; by default the waiting list of the vault open now).
    nonisolated static func freeSlots(snapshot: StoreSnapshot, isPro: Bool,
                                      locked: Set<String> = LockedItemsBox.shared.current) -> Int? {
        ItemLimit.freePlaces(snapshot, isPro: isPro, locked: locked)
    }

    // MARK: decisions

    /// Windows `ImportPlan.set_decision`: a decision the row cannot take is ignored.
    func set(_ d: ImportDecision, for id: ImportRow.ID) {
        guard let i = rows.firstIndex(where: { $0.id == id }), Self.allows(d, rows[i]) else { return }
        rows[i].decision = d
        recomputeLimits()
    }

    /// "Change all": one pass over the rows and one update (a `set` per row took minutes for 20,000 rows).
    func setAll(_ pick: (ImportRow) -> ImportDecision?) {
        var updated = rows
        for i in updated.indices {
            if let d = pick(updated[i]), Self.allows(d, updated[i]) { updated[i].decision = d }
        }
        rows = updated
        recomputeLimits()
    }

    /// Whether a row may take a decision. A conflict group's rows follow its decision (`setConflict`).
    nonisolated static func allows(_ d: ImportDecision, _ row: ImportRow) -> Bool {
        if row.conflictGroup != nil { return false }
        switch d {
        case .skip: return true
        case .create: return row.base == .new
        case .replace(let t), .merge(let t):
            return !row.isSkippedSource && row.base != .new && !row.inImportDuplicate && row.kind != .passkey
                && row.targetID == t && !row.readOnly
        case .keepBoth: return !row.isSkippedSource && row.base != .new && row.kind != .passkey
        }
    }

    /// The decision of a conflict group (rule 5); a decision the group cannot take (Skip without a vault login, an
    /// unknown option) is ignored. The group's rows follow it.
    func setConflict(_ d: ImportConflictDecision, for groupID: ImportConflictGroup.ID) {
        guard conflicts.indices.contains(groupID) else { return }
        var g = conflicts[groupID]
        switch d {
        case .pick(let o): guard g.options.indices.contains(o) else { return }
        case .skip: guard g.hasVault else { return }
        case .keepBoth: break
        }
        g.decision = d
        g.decided = true
        conflicts[groupID] = g
        Self.mirror(g, into: &rows)
        recomputeLimits()
    }

    /// "Use newest for all" (rule 8): every conflict group back to its default pick, the newest password.
    func useNewestForAll() {
        for i in conflicts.indices {
            conflicts[i].decision = .pick(0)
            conflicts[i].decided = true
            Self.mirror(conflicts[i], into: &rows)
        }
        recomputeLimits()
    }

    /// The rows shown one by one in the review (a conflict group's rows are reviewed as a group).
    var listedRows: [ImportRow] { rows.filter { $0.conflictGroup == nil } }

    /// Windows `recompute_limits`: rows beyond the free slots left are limited, in review order.
    /// Works on a copy and assigns once: each write to the published `rows` copies the whole array and notifies, so
    /// a write per row took minutes for 20,000 rows on the main actor.
    /// The walk is `LockedItems.placeArrivals` (contract 2026-12-01 L2): greedy, and a whole row is usable or waiting.
    private func recomputeLimits() {
        var updated = rows
        if let slots = freeSlots {
            let places = LockedItems.placeArrivals(costs: updated.map(\.newItems),
                                                   usable: ItemLimit.freeItems - slots, isPro: false)
            for i in updated.indices { updated[i].limited = places[i] == .locked }
        } else {
            for i in updated.indices { updated[i].limited = false }
        }
        rows = updated
        issues = baseIssues + totpIssues(updated)
    }

    /// The free plan's two-factor line: keys moved into hidden fields on the rows imported usable (a row that waits
    /// for Pro keeps its key, and a row that is not imported moves nothing).
    private func totpIssues(_ rows: [ImportRow]) -> [String] {
        guard freeSlots != nil else { return [] }
        var kept = 0
        for row in rows where row.keptDraft != nil && !row.limited && row.decision != .skip { kept += 1 }
        guard kept > 0 else { return [] }
        return [String(localized: "2FA codes need LocalGateKeys Pro: \(kept) keys kept as hidden custom fields.")]
    }

    private var importedCount: Int { rows.filter { $0.decision != .skip && !$0.limited }.count }

    /// Windows `limit_note`: "" on Pro.
    var limitNote: String {
        guard let slots = freeSlots else { return "" }
        let limited = rows.filter(\.limited).count
        if limited == 0 { return String(localized: "\(slots) free slots left on the free plan") }
        let imported = importedCount
        if importsWaiting { return Self.willBeImportedWaiting(imported, limited) }
        return String(localized: "\(imported) will be imported on the free plan; \(limited) need Pro")
    }

    /// The review summary line: what will be imported, the free-plan note and what is skipped.
    var summary: String {
        var parts: [String] = []
        let limited = rows.contains(where: \.limited)
        if !limited { let imported = importedCount; parts.append(String(localized: "\(imported) will be imported")) }
        if !limitNote.isEmpty { parts.append(limitNote) }
        let skipped = rows.filter { $0.decision == .skip && !$0.limited }.count
        if skipped > 0 { parts.append(String(localized: "\(skipped) skipped")) }
        return parts.joined(separator: " · ")
    }

    /// Whether Import writes anything (contract 2026-12-01 L9: a row that waits for Pro is imported too).
    var writesAnything: Bool {
        let waiting = importsWaiting
        return rows.contains { $0.decision != .skip && (!$0.limited || waiting) }
    }

    /// A row's state in the review list: a row past the free places "Waits for Pro" when it is imported waiting,
    /// else "Not imported".
    func stateText(_ row: ImportRow) -> String {
        guard row.limited else { return row.stateLabel }
        return importsWaiting ? Self.waitsForProLabel : String(localized: "Not imported")
    }

    /// The review header on the free plan (contract 2026-12-01 L9); nil on Pro, without a waiting list, or when
    /// every row fits.
    var freePlanHeader: String? {
        guard importsWaiting, let slots = freeSlots, rows.contains(where: \.limited) else { return nil }
        if slots == 0 { return Self.freeFullWaiting(used: usedPlaces) }
        return Self.freeRoomWaiting(used: usedPlaces, count: slots)
    }

    // MARK: waiting for Pro wording (contract 2026-12-01 L8; shared by the iPhone, iPad and Mac screens)

    nonisolated static var waitsForProLabel: String {
        String(localized: "importExport.waitsForPro", defaultValue: "Waits for Pro")
    }

    nonisolated static func willBeImportedWaiting(_ imported: Int, _ waiting: Int) -> String {
        String(localized: "importWorkflow.willBeImportedWaiting",
               defaultValue: "\(imported) will be ready to use on the free plan; \(waiting) will be imported and wait for Pro")
    }

    nonisolated static func freeRoomWaiting(used: Int, count: Int) -> String {
        let limit = ItemLimit.freeItems
        if count == 1 {
            return String(localized: "importSheet.freeRoomWaiting.one",
                          defaultValue: "Free plan: \(used) of \(limit) items used, so 1 more item can be ready to use. Everything else in the file is imported too and waits for Pro: it stays in your vault, and you can delete or export it at any time. Nothing is written until you choose Import.")
        }
        return String(localized: "importSheet.freeRoomWaiting.other",
                      defaultValue: "Free plan: \(used) of \(limit) items used, so \(count) more items can be ready to use. Everything else in the file is imported too and waits for Pro: it stays in your vault, and you can delete or export it at any time. Nothing is written until you choose Import.")
    }

    nonisolated static func freeFullWaiting(used: Int) -> String {
        let limit = ItemLimit.freeItems
        return String(localized: "importSheet.freeFullWaiting",
                      defaultValue: "The free plan is full (\(used) of \(limit) items). You can still import: new items are kept in your vault and wait for Pro.")
    }

    // MARK: format messages

    /// Windows `detect.SUPPORTED_FORMATS` labels.
    /// As `formatLabel(_:)`, but a Bitwarden CSV export (read by the Bitwarden reader) is called "Bitwarden CSV", as on
    /// Android (`ImportText.label`).
    nonisolated static func formatLabel(_ f: ImportFormat, data: Data) -> String {
        guard f == .bitwarden, let first = data.first(where: { ![0x20, 0x09, 0x0A, 0x0D, 0xEF, 0xBB, 0xBF].contains($0) }),
              first != UInt8(ascii: "{") else { return formatLabel(f) }
        return String(localized: "Bitwarden CSV")
    }

    nonisolated static func formatLabel(_ f: ImportFormat) -> String {
        switch f {
        case .appleCSV: return String(localized: "Safari passwords CSV")
        case .chrome, .edge, .brave: return String(localized: "Chrome / Edge / Brave passwords CSV")
        case .firefox: return String(localized: "Firefox logins CSV")
        case .bitwarden: return String(localized: "Bitwarden JSON")
        case .bitwardenEncrypted: return String(localized: "Bitwarden password-protected JSON")
        case .onePassword1PUX: return String(localized: "1Password export (.1pux)")
        case .onePasswordCSV: return String(localized: "1Password CSV")
        case .lastPass: return String(localized: "LastPass CSV")
        case .keePassKDBX: return String(localized: "KeePass 2 database (.kdbx)")
        case .keePassXML: return String(localized: "KeePass 2 XML export")
        case .keePassCSV: return String(localized: "KeePass / KeePassXC CSV")
        case .protonPass: return String(localized: "Proton Pass export (.zip / JSON)")
        case .dashlane: return String(localized: "Dashlane export (.zip of CSV files)")
        case .cxf: return String(localized: "Apple Passwords export")
        case .generic: return String(localized: "Generic CSV (choose columns)")
        case .nordPass: return String(localized: "NordPass CSV")
        case .keeper: return String(localized: "Keeper export (JSON / CSV)")
        case .enpass: return String(localized: "Enpass JSON")
        case .roboForm: return String(localized: "RoboForm CSV")
        }
    }

    /// Windows `app/import_export.py` `password_text`.
    nonisolated static func passwordPrompt(for f: ImportFormat) -> String {
        let label = formatLabel(f)
        return String(localized: "\(label) is encrypted.\nEnter the password that opens it (it is used once and not stored):")
    }

    /// The message for an importer error: a missing password asks for it by the format's name.
    nonisolated static func message(for error: ImportError, format: ImportFormat) -> String {
        if error == .needsPassword { return passwordPrompt(for: format) }
        return error.message
    }

    /// Whether to ask for the password again (wrong password, or a KeePass key file).
    nonisolated static func asksPasswordAgain(_ error: ImportError) -> Bool { error == .needsPassword || error.isWrongPassword }

    // MARK: commit

    /// Applies the reviewed rows in one commit (none when nothing changes), re-checking every target and the
    /// free slots against the store as it is now; a stale commit is planned again once.
    func commit(to store: any ItemStore) async throws -> ImportOutcome {
        do { return try await apply(to: store) } catch LocalStoreError.stale { return try await apply(to: store) }
    }

    /// Plans on the main actor (the reviewed rows, the 2FA lock seal and the waiting list stay here, in this order);
    /// the store commit and the read-back for the journal, which encrypt and write the whole vault, run off it.
    private func apply(to store: any ItemStore) async throws -> ImportOutcome {
        journal = nil
        pickSummary = ImportPickSummary()
        waitingIDs = []
        createdIDs = []
        let base = try store.load()
        var snap = base
        let date = now()
        let stamp = Int64(date.timeIntervalSince1970)
        if freeSlots != nil {
            // Items waiting for Pro do not count (contract 2026-12-01): the free places left now.
            let needed = rows.filter { !$0.limited }.reduce(0) { $0 + $1.newItems }
            if needed > max(0, ItemLimit.freeItems - ItemLimit.usableCount(snap)) { throw ImportReviewError.itemLimit }
        }
        let waits = importsWaiting
        var waiting: [String] = []
        var out = ImportOutcome(created: 0, updated: 0, skipped: 0, limited: 0)
        // `match` for every created login, without scanning the vault once per row (20,000-row imports, owner
        // decision 2026-11-19, B): the live logins' (origin, username), kept current as logins are created here
        // (an update never changes either).
        var logins = Self.loginKeys(in: snap)
        for listed in rows {
            if listed.limited && !waits { out.limited += 1; continue }
            // A row past the free places is imported waiting for Pro, with its two-factor key as it came.
            var row = listed
            if row.limited {
                out.limited += 1
                if let kept = row.keptDraft { row.draft = kept }
            }
            let mark = createdIDs.count
            defer { if listed.limited { waiting.append(contentsOf: createdIDs[mark...]) } }
            // A picked conflict group is written once, at its carrying row; its other rows are consumed (`.skip`).
            if let g = row.conflictGroup, case .pick(let o) = conflicts[g].decision, row.decision != .skip {
                switch try applyPick(conflicts[g], option: o, carrier: row, into: &snap, logins: &logins, at: stamp, date: date) {
                case .created: out.created += 1
                case .updated: out.updated += 1
                case .unchanged: out.skipped += 1
                }
                continue
            }
            switch row.decision {
            case .skip: out.skipped += 1
            case .create:
                if row.kind == .login, logins.contains([Array(row.origin.utf8), Array(row.username.utf8)]) {
                    throw ImportReviewError.targetChanged
                }
                if row.kind == .passkey, let p = row.draft.passkey, Self.hasPasskey(p, in: snap) { throw ImportReviewError.targetChanged }
                try create(row.draft, row: row, into: &snap, at: stamp, date: date, sourceDate: row.draft.modified)
                if row.draft.kind == .login, let origin = try? Origin.canonicalize(row.origin) {
                    logins.insert([Array(origin.utf8), Array(row.draft.username.utf8)])
                }
                out.created += 1
                if let e = row.extra { try create(e, row: row, into: &snap, at: stamp, date: date); out.created += 1 }
            case .keepBoth:
                if row.kind == .login {
                    var copy = Self.loginAsNote(row.draft, row.sourceRow)
                    copy.title = Self.prefix("\(row.draft.title) (imported copy)", Self.maxTitle)
                    try create(copy, row: row, into: &snap, at: stamp, date: date)
                    out.created += 1
                } else {
                    try create(row.draft, row: row, into: &snap, at: stamp, date: date)
                    out.created += 1
                    if let e = row.extra { try create(e, row: row, into: &snap, at: stamp, date: date); out.created += 1 }
                }
            case .replace(let id), .merge(let id):
                // A view-only item is never changed here, also when it became view-only after the review.
                if Self.isReadOnly(id, in: snap) { throw ImportReviewError.readOnly }
                let replace = if case .replace = row.decision { true } else { false }
                try update(row, target: id, title: replace, in: &snap, at: stamp)
                out.updated += 1
                if row.kind != .login, let e = row.extra {
                    try create(e, row: row, into: &snap, at: stamp, date: date); out.created += 1
                }
            }
        }
        if out.created + out.updated > 0 {
            let ids = ImportUndo.changedIDs(before: base, planned: snap)
            // 2FA lock (spec 2026-12-02 §2): imported 2FA secrets are sealed like any new secret while the lock is on.
            try Self.sealImportedTOTP(in: &snap, ids: ids, random: random)
            // The waiting list is written before the records (contract 2026-12-01 L9). A failed commit leaves ids of
            // items that were never written: they are pruned when the local data next opens.
            if !waiting.isEmpty, let write = writeWaiting {
                try write(waiting)
                waitingIDs = waiting
                out.waiting = waiting.count
            }
            // Versions an import replaces are kept as `import` history (feature pack §1.3). The task-local is set inside
            // the detached task: a detached task does not inherit it.
            let change = StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync)
            let committed = try await Task.detached(priority: .userInitiated) { () throws -> StoreSnapshot? in
                try HistoryContext.$changeType.withValue(.`import`) { try store.commit(change) }
                // The journal is read back from what was committed; a failure to read it only loses the undo.
                return try? store.load()
            }.value
            if let committed {
                journal = ImportUndo.journal(before: base, committed: committed, ids: ids, source: source, at: stamp,
                                             random: random)
            }
        }
        return out
    }

    /// Seals the plain 2FA secrets of the changed records under the lock that governs each (contract 8: the personal
    /// lock, or a shared collection's share lock); throws `totpLocked` when one needs a locked key (nothing is
    /// written). Shared with `VaultImporter`.
    static func sealImportedTOTP(in snap: inout StoreSnapshot, ids: [String], random: any RandomSource) throws {
        do {
            try TwoFactorLock.shared.sealImported(in: &snap, ids: ids, random: random)
        } catch TOTPLockError.locked {
            throw ImportReviewError.totpLocked
        }
    }

    /// `history`: older passwords a picked login keeps (newest first, at most `historyLimit`). A login's `created_at`
    /// is `sourceDate`, the source date of its password (rule 10), else `stamp`.
    private func create(_ d: ImportDraft, row: ImportRow, into snap: inout StoreSnapshot, at stamp: Int64, date: Date,
                        history: [String] = [], sourceDate: Int64? = nil) throws {
        let record: [String: JSONValue]
        let ns: Namespace
        switch d.kind {
        case .login:
            var r = EditorModel.newRecord(kind: .web, now: stamp, random: random)
            r["label"] = .string(d.title)
            r["username"] = .string(d.username)
            r["password"] = .string(d.password)
            r["created_at"] = .int(Self.sourceCreatedAt(sourceDate, now: stamp))
            var scope: [String: JSONValue] = ["origin": .string(row.origin)]
            let pages = Self.webPages(d.urls, origins: row.webURLs)
            if row.webURLs.count > 1 || !pages.isEmpty { scope["urls"] = Self.urlRows(row.webURLs, pages: pages) }
            r["scope"] = .object(scope)
            if !d.notes.isEmpty { r["notes"] = .string(d.notes) }
            if let t = Self.totpValue(d.totp) { r["totp"] = t }
            if !d.customFields.isEmpty { r["custom_fields"] = Self.fieldsJSON(d.customFields) }
            if !history.isEmpty {
                r["password_history"] = .array(history.prefix(Self.historyLimit).map {
                    JSONValue.object(["password": .string($0), "changed_at": .int(stamp)])
                })
            }
            r["tags"] = .array(sourceTagged(d.tags).map(JSONValue.string))
            r["favorite"] = .bool(d.favourite)
            record = r; ns = .entry
        case .passkey:
            guard let p = d.passkey, let key = PasskeyKey(pkcs8B64URL: base64URLNoPad(Array(p.pkcs8))) else {
                throw ImportReviewError.invalid(row: row.sourceRow, String(localized: "the passkey's private key could not be read"))
            }
            let made = PasskeyRecord.newPayload(rpID: p.rpID, rpName: "", userName: p.userName,
                                                userDisplayName: p.userDisplayName, userHandle: Array(p.userHandle),
                                                credentialID: Array(p.credentialID), key: key, today: Self.day(date))
            record = ["id": .string(EditorModel.uuid4(random)), "kind": .string("passkey"),
                      "title": .string(d.title.isEmpty ? made.title : d.title), "payload": made.fields,
                      "created_at": .int(stamp), "updated_at": .int(stamp), "favorite": .bool(false),
                      "tags": .array(sourceTagged([]).map(JSONValue.string))]
            ns = .item
        case .note, .card, .identity:
            var r = EditorModel.newRecord(kind: EditorKind(rawValue: d.kind.rawValue)!, now: stamp, random: random)
            r["title"] = .string(d.title)
            var tags = d.tags
            // The phone and the Mac have no collections: the folder becomes a tag (Windows' fallback).
            if !d.folder.isEmpty { tags = Self.cleanTags(tags + [Self.folderTag(d.folder)]) }
            r["tags"] = .array(sourceTagged(tags).map(JSONValue.string))
            r["favorite"] = .bool(d.favourite)
            r["payload"] = .object(Self.payload(d))
            record = r; ns = .item
        }
        guard let id = Self.put(record, ns: ns, into: &snap, isNew: true) else {
            throw ImportReviewError.invalid(row: row.sourceRow, String(localized: "the item could not be saved"))
        }
        createdIDs.append(id)
    }

    private func update(_ row: ImportRow, target id: String, title: Bool, in snap: inout StoreSnapshot, at stamp: Int64) throws {
        guard snap.meta[id]?.deleted != true, case .object(let w)? = snap.records[id],
              case .object(var rec)? = w["record"] else { throw ImportReviewError.targetChanged }
        guard let reviewed = row.targetRecord, EditorModel.same(.object(rec), reviewed) else {
            throw ImportReviewError.targetRevisionChanged
        }
        let d = row.draft
        let tags = sourceTagged(Self.cleanTags((rec["tags"]?.arrayValue ?? []).compactMap(\.stringValue) + d.tags))
        rec["tags"] = .array(tags.map(JSONValue.string))
        rec["favorite"] = .bool(d.favourite || rec["favorite"] == .bool(true))
        let ns: Namespace
        if row.kind == .login {
            if title { rec["label"] = .string(d.title) }
            if !(rec["password"]?.stringValue ?? "").utf8.elementsEqual(d.password.utf8) {
                rec = Self.withNewPassword(rec, d.password, at: stamp)
            }
            if !d.notes.isEmpty { rec["notes"] = .string(d.notes) }
            if let t = Self.totpValue(d.totp) { rec["totp"] = t }
            if !d.customFields.isEmpty { rec["custom_fields"] = Self.fieldsJSON(d.customFields) }
            let pages = Self.webPages(d.urls, origins: row.webURLs)
            if row.webURLs.count > 1 || !pages.isEmpty, case .object(var scope)? = rec["scope"] {
                // A login without rows has just its origin (desktop `web_urls` migrates it the same way).
                let existing = scope["urls"]?.arrayValue
                    ?? (scope["origin"]?.stringValue.map { [Self.urlRow($0, "exact_origin")] } ?? [])
                let added = Self.urlRows(row.webURLs, pages: pages).arrayValue!.filter { !existing.contains($0) }
                scope["urls"] = .array(Array((existing + added).prefix(Self.maxWebURLs)))
                rec["scope"] = .object(scope)
            }
            ns = .entry
        } else {
            if title { rec["title"] = .string(d.title) }
            var payload = Self.payload(d)
            if let t = rec["payload"]?.objectValue?["template_id"], t != .null { payload["template_id"] = t }
            rec["payload"] = .object(payload)
            ns = .item
        }
        rec["updated_at"] = .int(stamp)
        guard Self.put(rec, ns: ns, into: &snap) != nil else {
            throw ImportReviewError.invalid(row: row.sourceRow, String(localized: "the item could not be saved"))
        }
    }

    // MARK: conflicts (spec 2026-11-21-import-conflicts)

    private enum PickResult { case created, updated, unchanged }

    /// Writes a picked conflict group (rule 5, Keep this one). With a vault login: it is updated (refused when it
    /// changed since the review), the picked password becomes its password and the other passwords go to its history;
    /// its username, addresses and notes are kept. Without one: one login is created from the row carrying the picked
    /// password, with the other passwords in its history.
    private func applyPick(_ g: ImportConflictGroup, option o: Int, carrier: ImportRow, into snap: inout StoreSnapshot,
                           logins: inout Set<[[UInt8]]>, at stamp: Int64, date: Date) throws -> PickResult {
        let picked = g.options[o]
        let others = g.options.filter { $0.id != picked.id }.map(\.password)
        if let id = g.targetID {
            // A view-only item is never changed here, also when it became view-only after the review.
            if Self.isReadOnly(id, in: snap) { throw ImportReviewError.readOnly }
            guard snap.meta[id]?.deleted != true, case .object(let w)? = snap.records[id],
                  case .object(let stored)? = w["record"] else { throw ImportReviewError.targetChanged }
            guard let reviewed = g.targetRecord, EditorModel.same(.object(stored), reviewed) else {
                throw ImportReviewError.targetRevisionChanged
            }
            let (pickedRecord, saved) = Self.withPicked(stored, picked.password, others: others, at: stamp)
            var rec = pickedRecord
            let rowTags = picked.rowIDs.first.map { rows[$0].draft.tags } ?? []
            let tags = sourceTagged(Self.cleanTags((rec["tags"]?.arrayValue ?? []).compactMap(\.stringValue) + rowTags))
            rec["tags"] = .array(tags.map(JSONValue.string))
            // Rule 10: an imported password made current keeps its source date; keeping the vault's own leaves it alone.
            if !picked.fromVault { rec["created_at"] = .int(Self.sourceCreatedAt(picked.date, now: stamp)) }
            if rec == stored { return .unchanged }
            rec["updated_at"] = .int(stamp)
            guard Self.put(rec, ns: .entry, into: &snap) != nil else {
                throw ImportReviewError.invalid(row: carrier.sourceRow, String(localized: "the item could not be saved"))
            }
            pickSummary.logins += 1
            pickSummary.saved += saved
            return .updated
        }
        if logins.contains([Array(carrier.origin.utf8), Array(carrier.username.utf8)]) { throw ImportReviewError.targetChanged }
        let history = Array(others.filter { !$0.isEmpty }.prefix(Self.historyLimit))
        try create(carrier.draft, row: carrier, into: &snap, at: stamp, date: date, history: history, sourceDate: picked.date)
        if let origin = try? Origin.canonicalize(carrier.origin) {
            logins.insert([Array(origin.utf8), Array(carrier.draft.username.utf8)])
        }
        pickSummary.logins += 1
        pickSummary.saved += history.count
        return .created
    }

    /// `stored` with `picked` as its password and `others` (newest first) pushed to the front of its history with
    /// `changed_at = now`, skipping passwords already there; at most `historyLimit` kept (the oldest dropped). Also
    /// returns how many passwords were saved. Unchanged when there is nothing to do.
    nonisolated static func withPicked(_ stored: [String: JSONValue], _ picked: String, others: [String],
                                       at now: Int64) -> ([String: JSONValue], Int) {
        let current = stored["password"]?.stringValue ?? ""
        let history = stored["password_history"]?.arrayValue ?? []
        let held = history.compactMap { $0.objectValue?["password"]?.stringValue }
        var pushed: [String] = []
        for p in others where !p.isEmpty && !samePassword(p, picked) && !held.contains(where: { samePassword($0, p) })
            && !pushed.contains(where: { samePassword($0, p) }) {
            pushed.append(p)
        }
        if pushed.isEmpty && samePassword(current, picked) { return (stored, 0) }
        var record = stored
        let entries = pushed.map { JSONValue.object(["password": .string($0), "changed_at": .int(now)]) }
        record["password_history"] = .array(Array((entries + history).prefix(historyLimit)))
        if !samePassword(current, picked) {
            record["password"] = .string(picked)
            if case .int(let created)? = record["created_at"], created > now { record["created_at"] = .int(now) }
        }
        return (record, min(pushed.count, historyLimit))
    }

    /// Passwords compare as bytes, as everywhere in the import.
    nonisolated static func samePassword(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    /// Rule 10: a `created_at` (seconds) from a source date; none (or not positive) is `now`, never later than `now`.
    nonisolated static func sourceCreatedAt(_ date: Int64?, now: Int64) -> Int64 {
        guard let date, date > 0 else { return now }
        return min(date, now)
    }

    /// When the vault login's current password was set (rule 2). A login that came from an import (a `from-*` tag)
    /// keeps the source date of its password in `created_at` (rule 10); any other: its newest history entry's
    /// `changed_at`, else its `created_at`, else its `updated_at`.
    nonisolated static func vaultDate(_ r: [String: JSONValue]) -> Int64? {
        let tags = (r["tags"]?.arrayValue ?? []).compactMap(\.stringValue)
        if tags.contains(where: { $0.hasPrefix("from-") }), case .int(let t)? = r["created_at"], t > 0 { return t }
        if case .int(let t)? = r["password_history"]?.arrayValue?.first?.objectValue?["changed_at"] { return t }
        if case .int(let t)? = r["created_at"] { return t }
        if case .int(let t)? = r["updated_at"] { return t }
        return nil
    }

    /// The message `normalise` gives a repeat with another password; a conflict group replaces it.
    nonisolated static func differentPasswordIssue(_ number: Int, first: Int) -> String {
        String(localized: "Row \(number): same website and username as row \(first) but a different password; it will be kept as a secure note copy (choose Skip to drop it).")
    }

    /// Groups the login rows by (canonical origin, username) with the vault login `classify` found (rules 1-4). A group
    /// with two or more distinct passwords is a conflict, its rows follow its default pick; a group whose other
    /// passwords are all in the vault login's history already (an earlier run of the same import) is skipped. Groups
    /// on a view-only vault login keep today's per-row review. Also returns the row messages the groups replace.
    nonisolated static func groupConflicts(_ rows: inout [ImportRow]) -> ([ImportConflictGroup], Set<String>) {
        var order: [[[UInt8]]] = []
        var members: [[[UInt8]]: [Int]] = [:]
        for i in rows.indices where rows[i].kind == .login && !rows[i].isSkippedSource && !rows[i].origin.isEmpty {
            let key = [Array(rows[i].origin.utf8), Array(rows[i].username.utf8)]
            if members[key] == nil { order.append(key) }
            members[key, default: []].append(i)
        }
        var groups: [ImportConflictGroup] = []
        var resolved = Set<String>()
        for key in order {
            guard let ids = members[key], let first = ids.first else { continue }
            let head = rows[first]
            if head.targetID != nil && head.readOnly { continue }
            var options: [ImportConflictOption] = []
            var vault: [String: JSONValue]?
            if head.targetID != nil, let rec = head.targetRecord?.objectValue {
                vault = rec
                options.append(ImportConflictOption(id: 0, password: rec["password"]?.stringValue ?? "", fromVault: true,
                                                    rowIDs: [], date: vaultDate(rec)))
            }
            for i in ids {
                let d = rows[i].draft
                if let k = options.firstIndex(where: { samePassword($0.password, d.password) }) {
                    options[k].rowIDs.append(rows[i].id)
                    if let m = d.modified { options[k].date = max(options[k].date ?? m, m) }
                } else {
                    options.append(ImportConflictOption(id: 0, password: d.password, fromVault: false,
                                                        rowIDs: [rows[i].id], date: d.modified))
                }
            }
            guard options.count > 1 else { continue }
            if let vault {
                let held = (vault["password_history"]?.arrayValue ?? []).compactMap { $0.objectValue?["password"]?.stringValue }
                if options.allSatisfy({ o in o.fromVault || held.contains { samePassword($0, o.password) } }) {
                    for i in ids { rows[i].decision = .skip }
                    continue
                }
            }
            // Newest first, undated last; ties: the vault's password, then file order (the order built above).
            let sorted = options.enumerated().sorted { a, b in
                let da = a.element.date ?? Int64.min, db = b.element.date ?? Int64.min
                if da != db { return da > db }
                if a.element.fromVault != b.element.fromVault { return a.element.fromVault }
                return a.offset < b.offset
            }
            let ranked = sorted.enumerated().map { (n, pair) -> ImportConflictOption in
                var o = pair.element
                o.id = n
                return o
            }
            let group = ImportConflictGroup(id: groups.count, origin: head.origin, username: head.username, title: head.title,
                                            targetID: head.targetID, targetRecord: vault.map { JSONValue.object($0) },
                                            options: ranked, rowIDs: ids.map { rows[$0].id })
            for i in ids {
                rows[i].conflictGroup = group.id
                if i != first { resolved.insert(differentPasswordIssue(rows[i].sourceRow, first: head.sourceRow)) }
            }
            mirror(group, into: &rows)
            groups.append(group)
        }
        return (groups, resolved)
    }

    /// Sets the decisions of a group's rows from the group's decision (row ids are positions in `rows`), so the
    /// counts, the free-plan limit and the per-row apply follow it. Pick: one carrying row (Merge into the vault
    /// login, or Add for the row with the picked password), the others consumed. Keep both: today's per-row
    /// behaviour (the first row added when there is no vault login, one "(imported copy)" note per other password).
    nonisolated static func mirror(_ g: ImportConflictGroup, into rows: inout [ImportRow]) {
        var out: [Int: ImportDecision] = [:]
        switch g.decision {
        case .skip: break
        case .pick(let o):
            if let t = g.targetID {
                if let r = g.rowIDs.first { out[r] = .merge(t) }
            } else if g.options.indices.contains(o), let r = g.options[o].rowIDs.first {
                out[r] = .create
            }
        case .keepBoth:
            if !g.hasVault, let r = g.rowIDs.first { out[r] = .create }
            for option in g.options where !option.fromVault {
                guard let r = option.rowIDs.first, !option.rowIDs.contains(where: { out[$0] != nil }) else { continue }
                out[r] = .keepBoth
            }
        }
        for id in g.rowIDs where rows.indices.contains(id) { rows[id].decision = out[id] ?? .skip }
    }

    // MARK: source label (rule 6)

    /// The `from-<slug>` slug of a format.
    nonisolated static func sourceSlug(_ f: ImportFormat) -> String {
        switch f {
        case .bitwarden, .bitwardenEncrypted: return "bitwarden"
        case .onePassword1PUX, .onePasswordCSV: return "1password"
        case .lastPass: return "lastpass"
        case .dashlane: return "dashlane"
        case .keePassKDBX, .keePassXML, .keePassCSV: return "keepass"
        case .protonPass: return "protonpass"
        case .nordPass: return "nordpass"
        case .keeper: return "keeper"
        case .enpass: return "enpass"
        case .roboForm: return "roboform"
        case .chrome, .edge, .brave: return "chrome"
        case .firefox: return "firefox"
        case .appleCSV: return "safari"
        case .cxf: return "apple-passwords"
        case .generic: return "csv"
        }
    }

    /// The app a format comes from, as a conflict option names it.
    nonisolated static func sourceName(_ f: ImportFormat?) -> String {
        guard let f else { return String(localized: "Import file") }
        switch f {
        case .bitwarden, .bitwardenEncrypted: return "Bitwarden"
        case .onePassword1PUX, .onePasswordCSV: return "1Password"
        case .lastPass: return "LastPass"
        case .dashlane: return "Dashlane"
        case .keePassKDBX, .keePassXML, .keePassCSV: return "KeePass"
        case .protonPass: return "Proton Pass"
        case .nordPass: return "NordPass"
        case .keeper: return "Keeper"
        case .enpass: return "Enpass"
        case .roboForm: return "RoboForm"
        case .chrome: return "Chrome"
        case .edge: return "Edge"
        case .brave: return "Brave"
        case .firefox: return "Firefox"
        case .appleCSV: return "Safari"
        case .cxf: return "Apple Passwords"
        case .generic: return String(localized: "CSV file")
        }
    }

    /// `tags` with `tag` added, unless it is there already or the 20-tag cap is reached (never fails).
    nonisolated static func adding(_ tag: String?, to tags: [String]) -> [String] {
        guard let tag, !tag.isEmpty, len(tag) <= maxTagLength, tags.count < maxTags,
              !tags.contains(where: { $0.unicodeScalars.elementsEqual(tag.unicodeScalars) }) else { return tags }
        return tags + [tag]
    }

    /// The tag of this import's source, nil without a format.
    var sourceTag: String? { format.map { "from-" + Self.sourceSlug($0) } }

    private func sourceTagged(_ tags: [String]) -> [String] { Self.adding(sourceTag, to: tags) }

    // MARK: conflict wording (shared by the iPhone, iPad and Mac screens)

    nonisolated static let conflictSubtitle = String(localized: "Choose which one to keep")
    nonisolated static let chooserHeading = String(localized: "Which password is current?")
    nonisolated static let historyNote = String(localized: "The others are kept in password history. Keep both saves the imported password as a secure note instead.")
    nonisolated static let keepThisOne = String(localized: "Keep this one")
    nonisolated static let keepBothLabel = String(localized: "Keep both")
    nonisolated static let skipLabel = String(localized: "Skip")
    nonisolated static let useNewestForAllLabel = String(localized: "Use newest for all")
    nonisolated static let needsYourChoice = String(localized: "Needs your choice")

    /// "3 logins have different passwords" / "1 login has different passwords".
    nonisolated static func conflictTitle(_ n: Int) -> String { String(localized: "\(n) logins have different passwords") }
    /// "3 passwords".
    nonisolated static func passwordCount(_ n: Int) -> String { String(localized: "\(n) passwords") }
    /// "Found in 2 places".
    nonisolated static func foundIn(_ n: Int) -> String { String(localized: "Found in \(n) places") }
    /// "1 of 4".
    nonisolated static func position(_ i: Int, of n: Int) -> String { String(localized: "\(i) of \(n)") }

    /// A password as the chooser shows it until Show: dots and its last 4 characters (only dots when it is that short).
    nonisolated static func masked(_ password: String) -> String {
        let dots = "••••••••"
        return password.count > 4 ? dots + " " + String(password.suffix(4)) : dots
    }

    /// "Your vault and Bitwarden".
    func sources(of o: ImportConflictOption) -> String {
        var names: [String] = []
        if o.fromVault { names.append(String(localized: "Your vault")) }
        if !o.rowIDs.isEmpty { names.append(Self.sourceName(format)) }
        return ListFormatter.localizedString(byJoining: names)
    }

    /// "Bitwarden · changed 3 Mar 2026" or "Bitwarden · no date in export".
    func optionLine(_ o: ImportConflictOption) -> String {
        let names = sources(of: o)
        guard let t = o.date else { return String(localized: "\(names) · no date in export") }
        let day = Date(timeIntervalSince1970: TimeInterval(t)).formatted(date: .abbreviated, time: .omitted)
        return String(localized: "\(names) · changed \(day)")
    }

    // MARK: normalise (Windows normalise_records)

    nonisolated static func normalise(_ candidates: [ImportCandidate]) -> ([ImportRow], [String]) {
        var rows: [ImportRow] = []
        var issues: [String] = []
        var seen: [[[UInt8]]: (Int, String)] = [:]
        var seenPasskeys: Set<String> = []
        var upgradedRows: [Int] = []
        func add(_ number: Int, _ d: ImportDraft, extra: ImportDraft? = nil, web: [String] = [],
                 base: ImportRowStatus = .new, decision: ImportDecision = .create) {
            rows.append(ImportRow(id: rows.count, sourceRow: number, draft: d, extra: extra, webURLs: web, base: base,
                                  decision: decision))
        }
        for (index, c) in candidates.enumerated() {
            let number = c.sourceRow ?? index + 1
            var d = draft(from: c)
            if hasNull(d) {
                let m = String(localized: "Row \(number): null characters in fields; skipped.")
                issues.append(m); add(number, d, base: .skipped(m), decision: .skip); continue
            }
            if !d.folder.isEmpty { d.folder = strip(d.folder.replacingOccurrences(of: "\\", with: "/"), "/ ") }
            d.tags = cleanTags(d.tags)
            fitFields(&d, number, &issues)
            switch d.kind {
            case .passkey:
                guard let p = d.passkey else { continue }
                let key = PasskeyRecord.normaliseRPID(p.rpID) + "\u{0}" + base64URLNoPad(Array(p.credentialID))
                if !seenPasskeys.insert(key).inserted { add(number, d, base: .duplicate, decision: .skip) } else { add(number, d) }
            case .login:
                let (web, other, upgraded) = webRows(d.urls)
                var reason = ""
                if web.isEmpty {
                    reason = d.urls.isEmpty
                        ? String(localized: "Row \(number): login has no website address; imported as a secure note.")
                        : String(localized: "Row \(number): login has no usable website address; imported as a secure note.")
                } else if d.password.isEmpty {
                    reason = String(localized: "Row \(number): login has no password; imported as a secure note.")
                }
                else if len(d.password) > 4096 || len(d.username) > 512 {
                    let m = String(localized: "Row \(number): password or username is longer than the vault allows; skipped.")
                    issues.append(m); add(number, d, base: .skipped(m), decision: .skip); continue
                }
                if !reason.isEmpty {
                    issues.append(reason)
                    var note = loginAsNote(d, number)
                    fitNotes(&note, number, &issues)
                    add(number, note); continue
                }
                if upgraded { upgradedRows.append(number) }
                for url in other {
                    let host = url.components(separatedBy: "://").last!.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
                    if !addField(&d, "Other website or app", url, hidden: host.contains("@")) {
                        issues.append(String(localized: "Row \(number): too many custom fields; an extra address was not imported."))
                    }
                }
                if !d.totp.isEmpty, totpValue(d.totp) == nil {
                    issues.append(String(localized: "Row \(number): one-time password secret is not valid; kept as a hidden custom field."))
                    _ = addField(&d, "One-time password (unrecognised)", d.totp, hidden: true)
                    d.totp = ""
                }
                let tag = folderTag(d.folder)
                if !tag.isEmpty { d.tags = cleanTags(d.tags + [tag]) }
                fitNotes(&d, number, &issues)
                d.title = title(d, number, fallback: web[0])
                let key = [Array(web[0].utf8), Array(d.username.utf8)]
                if let (first, password) = seen[key] {
                    if password.utf8.elementsEqual(d.password.utf8) {
                        issues.append(String(localized: "Row \(number): same account as row \(first); skipped."))
                        add(number, d, web: web, base: .duplicate, decision: .skip)
                    } else {
                        issues.append(differentPasswordIssue(number, first: first))
                        add(number, d, web: web, base: .duplicate, decision: .keepBoth)
                    }
                } else {
                    seen[key] = (number, d.password)
                    add(number, d, web: web)
                }
            case .card:
                if !d.card.isEmpty {
                    if let problem = cardProblem(d) {
                        issues.append(String(localized: "Row \(number): card details could not be stored as a payment card (\(problem)); imported as a secure note."))
                        var note = cardAsNote(d, number)
                        fitNotes(&note, number, &issues)
                        add(number, note); continue
                    }
                    d.title = title(d, number)
                    let extra = companion(d, d.title, d.customFields)
                    d.customFields = []
                    add(number, d, extra: extra.map { fitted($0, number, &issues) }); continue
                }
                var note = cardAsNote(d, number)
                fitNotes(&note, number, &issues)
                note.title = title(note, number)
                add(number, fitted(note, number, &issues))
            case .identity:
                var extraFields: [ImportCustomField] = []
                var kept: [String: String] = [:]
                var total = 0
                for name in d.identity.keys.sorted() {
                    let value = d.identity[name]!
                    guard let limit = identityLimits[name], len(value) <= limit, total + len(value) <= identityMaxTotal else {
                        extraFields.append(ImportCustomField(name: capitalize(name.replacingOccurrences(of: "_", with: " ")),
                                                             value: prefix(value, maxFieldValue), hidden: false))
                        continue
                    }
                    kept[name] = value; total += len(value)
                }
                if !extraFields.isEmpty {
                    let names = Set(extraFields.map { Casefold.fold($0.name) }).sorted().joined(separator: ", ")
                    issues.append(String(localized: "Row \(number): identity values without a matching identity field (\(names)) were kept in an 'extra details' secure note."))
                }
                d.identity = kept
                d.title = title(d, number)
                var extra = companion(d, d.title, extraFields + d.customFields, notes: d.notes)
                if extra != nil { fitNotes(&extra!, number, &issues) }
                add(number, d, extra: extra.map { fitted($0, number, &issues) })
            case .note:
                fitNotes(&d, number, &issues)
                d.title = title(d, number)
                add(number, fitted(d, number, &issues))
            }
        }
        if !upgradedRows.isEmpty {
            let shown = upgradedRows.prefix(10).map(String.init).joined(separator: ", ") + (upgradedRows.count > 10 ? " ..." : "")
            let upgradedCount = upgradedRows.count
            issues.append(String(localized: "\(upgradedCount) login(s) used plain http:// addresses and were saved for https:// (rows \(shown)); LocalGateKeys only fills passwords over HTTPS."))
        }
        return (rows, issues)
    }

    private nonisolated static func fitted(_ d: ImportDraft, _ number: Int, _ issues: inout [String]) -> ImportDraft {
        var d = d; fitFields(&d, number, &issues); return d
    }

    /// The candidate as a Windows `ImportedRecord`. A two-factor key on a note, card or identity has no field of
    /// its own there: it is kept as a hidden custom field, as Windows keeps a login's key in a secure note.
    nonisolated static func draft(from c: ImportCandidate) -> ImportDraft {
        var d = ImportDraft(kind: .note, title: c.title, urls: c.urls, customFields: c.customFields, tags: c.tags,
                            folder: c.folder, favourite: c.favourite)
        switch c.kind {
        case .login(let f):
            d.kind = .login; d.username = f.username; d.password = f.password; d.notes = f.notes; d.totp = f.otpauth ?? ""
            d.modified = c.modified
        case .passkey(let p): d.kind = .passkey; d.passkey = p
        case .note(let f): d.kind = .note; d.notes = f.notes
        case .card(let f): d.kind = .card; d.notes = f.notes; d.card = f.values
        case .identity(let f): d.kind = .identity; d.notes = f.notes; d.identity = f.values
        }
        if d.kind != .login, d.kind != .passkey, let t = c.totp, !t.isEmpty {
            _ = addField(&d, "One-time password (otpauth)", t, hidden: true)
        }
        return d
    }

    /// Windows `_keep_totp_as_fields`: on the free plan a login's two-factor key becomes a hidden custom field.
    /// Ruling B (owner decision 2026-11-19, C): a login with 50 custom fields already, or whose link is longer than a
    /// field holds, is left exactly as it came, with its key as the login's two-factor key (no cut-off field).
    nonisolated static func keepTOTPAsFields(_ rows: inout [ImportRow]) -> [String] {
        var kept = 0
        for i in rows.indices where rows[i].kind == .login && !rows[i].draft.totp.isEmpty {
            if rows[i].draft.customFields.count >= maxFields || len(rows[i].draft.totp) > maxFieldValue { continue }
            let original = rows[i].draft
            if addField(&rows[i].draft, "Two-factor key (needs Pro)", rows[i].draft.totp, hidden: true) {
                rows[i].draft.totp = ""; kept += 1
                rows[i].keptDraft = original
            }
        }
        guard kept > 0 else { return [] }
        return [String(localized: "2FA codes need LocalGateKeys Pro: \(kept) keys kept as hidden custom fields.")]
    }

    // MARK: classify (Windows classify_rows)

    nonisolated static func classify(_ rows: inout [ImportRow], against snap: StoreSnapshot) {
        var logins: [[[UInt8]]: (String, [String: JSONValue])] = [:]
        var catalog: [String: (String, [String: JSONValue])] = [:]
        let records = snap.itemRecords   // never a collection state
        for id in records.keys.sorted() where snap.meta[id]?.deleted != true {
            guard case .object(let w)? = records[id], case .object(let r)? = w["record"] else { continue }
            if w["ns"] == .string(Namespace.entry.rawValue), r["kind"] == .string("web"),
               case .string(let raw)? = r["scope"]?.objectValue?["origin"], let origin = try? Origin.canonicalize(raw) {
                let key = [Array(origin.utf8), Array((r["username"]?.stringValue ?? "").utf8)]
                if logins[key] == nil { logins[key] = (id, r) }
            } else if w["ns"] == .string(Namespace.item.rawValue), case .string(let kind)? = r["kind"] {
                let key = kind + "\u{0}" + Casefold.fold(r["title"]?.stringValue ?? "")
                if catalog[key] == nil { catalog[key] = (id, r) }
            }
        }
        for i in rows.indices {
            let row = rows[i]
            if row.isSkippedSource { continue }
            if row.inImportDuplicate {
                // A copy kept by an earlier run of the same import is not made again.
                if row.decision == .keepBoth, row.kind == .login {
                    var copy = loginAsNote(row.draft, row.sourceRow)
                    copy.title = prefix("\(row.draft.title) (imported copy)", maxTitle)
                    if let (_, r) = catalog["note\u{0}" + Casefold.fold(copy.title)], sameItem(r, copy) { rows[i].decision = .skip }
                }
                continue
            }
            let target: (String, [String: JSONValue])
            let same: Bool
            switch row.kind {
            case .login:
                guard let t = logins[[Array(row.origin.utf8), Array(row.username.utf8)]] else { continue }
                target = t
                same = (t.1["password"]?.stringValue ?? "").utf8.elementsEqual(row.draft.password.utf8)
            case .passkey:
                guard let p = row.draft.passkey, let id = passkeyID(p, in: snap),
                      case .object(let w)? = snap.records[id], case .object(let r)? = w["record"] else { continue }
                target = (id, r); same = true
            case .note, .card, .identity:
                guard let t = catalog[row.kind.rawValue + "\u{0}" + Casefold.fold(row.title)] else { continue }
                target = t; same = sameItem(t.1, row.draft)
            }
            rows[i].targetID = target.0
            rows[i].targetRecord = .object(target.1)
            rows[i].base = same ? .duplicate : .conflict
            rows[i].decision = .skip
            rows[i].readOnly = isReadOnly(target.0, in: snap)
        }
    }

    /// Whether `itemID` is in a collection this vault holds view only: as a member of a view-only share (a damaged
    /// share store fails closed) or through another of this person's devices (`csl:` links); `EditorModel.itemIsReadOnly`.
    nonisolated static func isReadOnly(_ itemID: String, in snap: StoreSnapshot) -> Bool {
        let readOnly = ShareGroups.readOnlyCollectionIDs(in: snap).union(CollectionCatalog.linkedReadOnlyIDs(in: snap))
        if readOnly.isEmpty { return false }
        return CollectionCatalog.memberships(of: itemID, in: snap).contains { readOnly.contains($0) }
    }

    private nonisolated static func sameItem(_ stored: [String: JSONValue], _ d: ImportDraft) -> Bool {
        let p = stored["payload"]?.objectValue ?? [:]
        switch d.kind {
        case .note:
            return p["body"]?.stringValue ?? "" == d.notes && (p["fields"] ?? .array([])) == fieldsJSON(d.customFields)
        case .card:
            let wanted = normalisedCard(d) ?? [:]
            return ["number", "expiry", "cardholder"].allSatisfy { (p[$0] ?? .string("")) == (wanted[$0] ?? .string("")) }
        case .identity:
            var stored = p; stored["template_id"] = nil
            return stored == d.identity.mapValues(JSONValue.string)
        case .login, .passkey: return false
        }
    }

    // MARK: Windows helpers

    nonisolated static func len(_ s: String) -> Int { s.unicodeScalars.count }

    /// The first `n` code points (Python slicing).
    nonisolated static func prefix(_ s: String, _ n: Int) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.prefix(n)))
    }

    nonisolated static func strip(_ s: String, _ chars: String? = nil) -> String {
        guard let chars else { return s.trimmingCharacters(in: .whitespacesAndNewlines) }
        return s.trimmingCharacters(in: CharacterSet(charactersIn: chars))
    }

    private nonisolated static func capitalize(_ s: String) -> String {
        guard let first = s.first else { return s }
        return String(first).uppercased() + s.dropFirst().lowercased()
    }

    /// Windows `_web_url`: (canonical origin, upgraded from http), or nil when the text is not a website.
    nonisolated static func webURL(_ value: String) -> (String, Bool)? {
        var text = strip(value)
        guard !text.isEmpty, !text.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }),
              len(text) <= 2048 else { return nil }
        if !text.contains("://") {
            let host = text.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            guard host.contains("."), !host.hasPrefix("."), !host.contains("@") else { return nil }
            text = "https://" + text
        }
        guard let sep = text.range(of: "://") else { return nil }
        let scheme = text[..<sep.lowerBound].lowercased()
        let rest = String(text[sep.upperBound...])
        let netloc = String(rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" })
        if netloc.contains("@") { return nil }
        var host = netloc.lowercased()
        if host.hasPrefix("["), let close = host.firstIndex(of: "]") { host = String(host[host.index(after: host.startIndex)..<close]) }
        else if let colon = host.firstIndex(of: ":") { host = String(host[..<colon]) }
        var upgraded = false
        if scheme == "http", !["localhost", "127.0.0.1", "::1"].contains(host) { text = "https://" + rest; upgraded = true }
        guard let origin = try? Origin.canonicalize(Origin.originOf(text)) else { return nil }
        return (origin, upgraded)
    }

    /// Windows `_web_rows`: (website origins, at most 20; other addresses; any upgraded).
    nonisolated static func webRows(_ urls: [String]) -> ([String], [String], Bool) {
        var rows: [String] = [], other: [String] = [], upgradedAny = false
        for url in urls {
            guard let (origin, upgraded) = webURL(url) else { other.append(url); continue }
            upgradedAny = upgradedAny || upgraded
            if !rows.contains(where: { $0.utf8.elementsEqual(origin.utf8) }) { rows.append(origin) }
        }
        if rows.count > maxWebURLs { other += rows[maxWebURLs...]; rows = Array(rows.prefix(maxWebURLs)) }
        return (rows, other, upgradedAny)
    }

    /// Windows `_web_page` (2026-10-29): the full page address of a website URL whose origin is `origin`, or nil
    /// when it is just the site. Same upgrade rules as `webURL`; `normalize_url` form (no fragment).
    nonisolated static func webPage(_ value: String, origin: String) -> String? {
        var text = strip(value)
        if !text.contains("://") { text = "https://" + text }
        if text.prefix(7).lowercased() == "http://", !origin.hasPrefix("http://") { text = "https://" + text.dropFirst(7) }
        guard let page = try? Origin.normalizeURL(text),
              let pageOrigin = try? Origin.canonicalize(Origin.originOf(page)),
              pageOrigin.utf8.elementsEqual(origin.utf8) else { return nil }
        return page.utf8.elementsEqual(origin.utf8) || page.utf8.elementsEqual((origin + "/").utf8) ? nil : page
    }

    /// Windows `_web_rows` page rows: the full addresses of `urls` (deduplicated) on one of `origins`. They are stored
    /// as `starts_with` rows after the exact-origin rows, so they match only pages those rows already match.
    nonisolated static func webPages(_ urls: [String], origins: [String]) -> [String] {
        var out: [String] = []
        for url in urls {
            guard let (origin, _) = webURL(url), origins.contains(where: { $0.utf8.elementsEqual(origin.utf8) }),
                  let page = webPage(url, origin: origin), !out.contains(where: { $0.utf8.elementsEqual(page.utf8) }) else { continue }
            out.append(page)
        }
        return out
    }

    nonisolated static func urlRow(_ url: String, _ match: String) -> JSONValue {
        .object(["url": .string(url), "match": .string(match)])
    }

    nonisolated static func urlRows(_ origins: [String], pages: [String] = []) -> JSONValue {
        .array(Array((origins.map { urlRow($0, "exact_origin") } + pages.map { urlRow($0, "starts_with") }).prefix(maxWebURLs)))
    }

    /// Windows `_add_field`: false when the field did not fit whole.
    @discardableResult
    nonisolated static func addField(_ d: inout ImportDraft, _ name: String, _ value: String, hidden: Bool) -> Bool {
        if value.isEmpty { return true }
        if d.customFields.count >= maxFields { return false }
        d.customFields.append(ImportCustomField(name: prefix(name, maxFieldName), value: prefix(value, maxFieldValue), hidden: hidden))
        return len(value) <= maxFieldValue
    }

    /// Windows `_fit_notes`: notes past the vault limit move into "Notes (continued N)" fields.
    nonisolated static func fitNotes(_ d: inout ImportDraft, _ number: Int, _ issues: inout [String], limit: Int = maxNoteBody) {
        guard len(d.notes) > limit else { return }
        var overflow = Array(d.notes.unicodeScalars.dropFirst(limit))
        d.notes = prefix(d.notes, limit)
        var part = 1
        while !overflow.isEmpty, d.customFields.count < maxFields {
            d.customFields.append(ImportCustomField(name: "Notes (continued \(part))",
                                                    value: String(String.UnicodeScalarView(overflow.prefix(maxFieldValue))), hidden: false))
            overflow = Array(overflow.dropFirst(maxFieldValue)); part += 1
        }
        if !overflow.isEmpty {
            let count = grouped(overflow.count)
            issues.append(String(localized: "Row \(number): notes are longer than the vault allows; the last \(count) characters were not imported."))
        }
    }

    /// Windows `_fit_fields`: at most 50 fields, 100-character names, 4,096-character values.
    nonisolated static func fitFields(_ d: inout ImportDraft, _ number: Int, _ issues: inout [String]) {
        d.customFields = d.customFields.prefix(maxFields).map { f in
            let name = prefix(f.name, maxFieldName)
            var value = f.value
            if len(value) > maxFieldValue {
                let limit = grouped(maxFieldValue)
                issues.append(String(localized: "Row \(number): custom field '\(name)' was shortened to \(limit) characters."))
                value = prefix(value, maxFieldValue)
            }
            return ImportCustomField(name: name, value: value, hidden: f.hidden)
        }
    }

    private nonisolated static func grouped(_ n: Int) -> String {
        let f = NumberFormatter(); f.numberStyle = .decimal; f.groupingSeparator = ","; f.locale = Locale(identifier: "en_US_POSIX")
        f.usesGroupingSeparator = true; f.groupingSize = 3
        return f.string(from: NSNumber(value: n)) ?? String(n)
    }

    nonisolated static func hasNull(_ d: ImportDraft) -> Bool {
        var values = [d.title, d.username, d.password, d.notes, d.totp, d.folder] + d.urls
        values += Array(d.identity.values) + Array(d.card.values)
        for f in d.customFields { values += [f.name, f.value] }
        return values.contains { $0.unicodeScalars.contains("\u{0}") }
    }

    /// Windows `_folder_tag`: "Work / Sub", the last 40 characters.
    nonisolated static func folderTag(_ folder: String) -> String {
        let parts = folder.replacingOccurrences(of: "\\", with: "/").components(separatedBy: "/").map { strip($0) }.filter { !$0.isEmpty }
        let text = parts.joined(separator: " / ")
        return strip(String(String.UnicodeScalarView(text.unicodeScalars.suffix(maxTagLength))))
    }

    /// Windows `_clean_tags`: stripped, 40 characters, no repeats, at most 20.
    nonisolated static func cleanTags(_ tags: [String]) -> [String] {
        var out: [String] = []
        for tag in tags {
            let text = prefix(strip(tag), maxTagLength)
            if !text.isEmpty, !out.contains(where: { $0.unicodeScalars.elementsEqual(text.unicodeScalars) }) { out.append(text) }
        }
        return Array(out.prefix(maxTags))
    }

    /// Windows `_title`: the title, else the fallback, username or first address, at most 512 characters.
    nonisolated static func title(_ d: ImportDraft, _ number: Int, fallback: String = "") -> String {
        let raw = [d.title, fallback, d.username, d.urls.first ?? ""].first { !$0.isEmpty } ?? "Imported row \(number)"
        let text = prefix(strip(raw), maxTitle)
        return text.isEmpty ? "Imported row \(number)" : text
    }

    /// The vault `totp` object for an `otpauth://` URI, or nil when it is not valid (Windows `totp_dict`).
    nonisolated static func totpValue(_ uri: String) -> JSONValue? {
        guard !uri.isEmpty, let c = try? TOTP.parseOtpauthURI(uri) else { return nil }
        return .object(["secret": .string(c.secret), "algorithm": .string(c.algorithm),
                        "digits": .int(Int64(c.digits)), "period": .int(Int64(c.period))])
    }

    nonisolated static func fieldsJSON(_ fields: [ImportCustomField]) -> JSONValue {
        .array(fields.map { .object(["name": .string($0.name), "value": .string($0.value), "hidden": .bool($0.hidden)]) })
    }

    /// Windows `_login_as_note`: a secure note keeping every value of a login.
    nonisolated static func loginAsNote(_ d: ImportDraft, _ number: Int) -> ImportDraft {
        var fields: [ImportCustomField] = []
        for (i, url) in d.urls.enumerated() {
            fields.append(ImportCustomField(name: i == 0 ? "Website" : "Website \(i + 1)", value: prefix(url, maxFieldValue), hidden: false))
        }
        if !d.username.isEmpty { fields.append(ImportCustomField(name: "Username", value: prefix(d.username, maxFieldValue), hidden: false)) }
        if !d.password.isEmpty { fields.append(ImportCustomField(name: "Password", value: prefix(d.password, maxFieldValue), hidden: true)) }
        if !d.totp.isEmpty {
            fields.append(ImportCustomField(name: "One-time password (otpauth)", value: prefix(d.totp, maxFieldValue), hidden: true))
        }
        fields += d.customFields
        return ImportDraft(kind: .note, title: title(d, number), notes: d.notes, customFields: Array(fields.prefix(maxFields)),
                           tags: d.tags, folder: d.folder, favourite: d.favourite)
    }

    /// Windows `_card_as_note`.
    nonisolated static func cardAsNote(_ d: ImportDraft, _ number: Int) -> ImportDraft {
        let labels = [("cardholder", "Cardholder", false), ("number", "Card number", true), ("expiry", "Expiry", false),
                      ("cvv", "Security code", true), ("pin", "PIN", true), ("brand", "Brand", false)]
        var fields = labels.compactMap { key, label, hidden in
            d.card[key].flatMap { $0.isEmpty ? nil : ImportCustomField(name: label, value: $0, hidden: hidden) }
        }
        fields += d.customFields
        return ImportDraft(kind: .note, title: title(d, number), notes: d.notes, customFields: Array(fields.prefix(maxFields)),
                           tags: d.tags, folder: d.folder, favourite: d.favourite)
    }

    /// Windows `_companion`: the "extra details" note for values a card or identity cannot hold.
    nonisolated static func companion(_ d: ImportDraft, _ title: String, _ fields: [ImportCustomField], notes: String = "") -> ImportDraft? {
        if fields.isEmpty && notes.isEmpty { return nil }
        return ImportDraft(kind: .note, title: prefix("\(title) (extra details)", maxTitle), notes: notes,
                           customFields: Array(fields.prefix(maxFields)), tags: d.tags, folder: d.folder)
    }

    /// Windows `card_payload` before validation: a `MM/20YY` expiry becomes `MM/YY`.
    nonisolated static func cardFields(_ d: ImportDraft) -> [String: JSONValue] {
        var expiry = d.card["expiry"] ?? ""
        let parts = expiry.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        if parts.count == 2, parts[1].count == 4, parts[1].hasPrefix("20") { expiry = parts[0] + "/" + parts[1].dropFirst(2) }
        return ["cardholder": .string(d.card["cardholder"] ?? ""), "number": .string(d.card["number"] ?? ""),
                "expiry": .string(expiry), "cvv": .string(d.card["cvv"] ?? ""), "pin": .string(d.card["pin"] ?? ""),
                "notes": .string(d.notes)]
    }

    /// The card payload as the vault stores it, or nil when the vault refuses it.
    nonisolated static func normalisedCard(_ d: ImportDraft) -> [String: JSONValue]? {
        let record: JSONValue = .object(["id": .string("00000000-0000-4000-8000-000000000000"), "kind": .string("card"),
                                         "title": .string("card"), "created_at": .int(0), "updated_at": .int(0),
                                         "payload": .object(cardFields(d))])
        guard case .object(let o)? = try? Normalise.normalForm(ns: .item, record: record) else { return nil }
        return o["payload"]?.objectValue
    }

    private nonisolated static func cardProblem(_ d: ImportDraft) -> String? {
        let record: JSONValue = .object(["id": .string("00000000-0000-4000-8000-000000000000"), "kind": .string("card"),
                                         "title": .string("card"), "created_at": .int(0), "updated_at": .int(0),
                                         "payload": .object(cardFields(d))])
        do { _ = try Normalise.normalForm(ns: .item, record: record); return nil } catch {
            if case NormaliseError.rejected(let m) = error { return m }
            return "\(error)"
        }
    }

    nonisolated static func payload(_ d: ImportDraft) -> [String: JSONValue] {
        switch d.kind {
        case .card: return cardFields(d)
        case .identity: return d.identity.mapValues(JSONValue.string)
        default: return ["body": .string(d.notes), "fields": fieldsJSON(d.customFields)]
        }
    }

    // MARK: shared with VaultImporter and SafariImporter

    /// The (canonical origin, username) of every live web login in `snapshot`, as UTF-8 (what `match` compares).
    nonisolated static func loginKeys(in snapshot: StoreSnapshot) -> Set<[[UInt8]]> {
        var keys = Set<[[UInt8]]>()
        for (id, record) in snapshot.itemRecords where snapshot.meta[id]?.deleted != true {
            guard case .object(let w) = record, w["ns"] == .string(Namespace.entry.rawValue),
                  case .object(let r)? = w["record"], r["kind"] == .string("web"),
                  case .string(let raw)? = r["scope"]?.objectValue?["origin"],
                  let canonical = try? Origin.canonicalize(raw),
                  case .string(let user)? = r["username"] else { continue }
            keys.insert([Array(canonical.utf8), Array(user.utf8)])
        }
        return keys
    }

    /// The live web login with this canonical origin and exactly this username (desktop `_web_login_match`).
    /// Deleted items are not matched.
    nonisolated static func match(origin: String, username: String, in snapshot: StoreSnapshot) -> String? {
        let records = snapshot.itemRecords
        for id in records.keys.sorted() where snapshot.meta[id]?.deleted != true {
            guard case .object(let w)? = records[id], w["ns"] == .string(Namespace.entry.rawValue),
                  case .object(let r)? = w["record"], r["kind"] == .string("web"),
                  case .string(let raw)? = r["scope"]?.objectValue?["origin"],
                  let canonical = try? Origin.canonicalize(raw), canonical.utf8.elementsEqual(origin.utf8),
                  case .string(let user)? = r["username"], user.utf8.elementsEqual(username.utf8) else { continue }
            return id
        }
        return nil
    }

    /// `stored` with `password` replaced; the old one goes to the front of `password_history` (at most 5).
    nonisolated static func withNewPassword(_ stored: [String: JSONValue], _ password: String, at now: Int64) -> [String: JSONValue] {
        var record = stored
        var history = record["password_history"]?.arrayValue ?? []
        history.insert(.object(["password": .string(stored["password"]?.stringValue ?? ""), "changed_at": .int(now)]), at: 0)
        record["password_history"] = .array(Array(history.prefix(historyLimit)))
        record["password"] = .string(password)
        record["updated_at"] = .int(now)
        if case .int(let created)? = record["created_at"], created > now { record["created_at"] = .int(now) }
        return record
    }

    /// Normalises and wraps the record into the snapshot as the editor does. The record id, or nil when
    /// `Normalise` refuses it or a new id collides.
    @discardableResult
    nonisolated static func put(_ record: [String: JSONValue], ns: Namespace, into snapshot: inout StoreSnapshot,
                                isNew: Bool = false) -> String? {
        guard let normal = try? Normalise.normalForm(ns: ns, record: .object(record)),
              case .object(let o) = normal, case .string(let id)? = o["id"] else { return nil }
        if isNew, snapshot.records[id] != nil { return nil }
        snapshot.records[id] = Wrapper.make(ns: ns, record: normal)
        return id
    }

    /// The live passkey with this relying party and credential id; passkeys are never overwritten.
    nonisolated static func passkeyID(_ p: PasskeyFields, in snapshot: StoreSnapshot) -> String? {
        let rp = PasskeyRecord.normaliseRPID(p.rpID), cred = base64URLNoPad(Array(p.credentialID))
        let records = snapshot.itemRecords
        for id in records.keys.sorted() where snapshot.meta[id]?.deleted != true {
            guard case .object(let o)? = records[id], o["ns"] == .string(Namespace.item.rawValue),
                  case .object(let rec)? = o["record"], rec["kind"] == .string("passkey"),
                  case .object(let payload)? = rec["payload"] else { continue }
            if PasskeyRecord.normaliseRPID(payload["relying_party_id"]?.stringValue ?? "") == rp,
               payload["credential_id"]?.stringValue == cred { return id }
        }
        return nil
    }

    nonisolated static func hasPasskey(_ p: PasskeyFields, in snapshot: StoreSnapshot) -> Bool { passkeyID(p, in: snapshot) != nil }

    nonisolated static func day(_ date: Date) -> String {
        let f = DateFormatter()
        f.calendar = Calendar(identifier: .gregorian); f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd"
        return f.string(from: date)
    }

    nonisolated static func cap(_ messages: [String]) -> [String] {
        guard messages.count > maxDiagnostics else { return messages }
        let extra = messages.count - maxDiagnostics
        return Array(messages.prefix(maxDiagnostics)) + [String(localized: "...and \(extra) more messages.")]
    }
}
