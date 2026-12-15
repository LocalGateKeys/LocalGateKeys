import Foundation
import Darwin
import Observation
import AppSharedMac

/// The Mac Import & export page (Windows `app/import_export.py` and `app/phone_backup_web.py`, the iPhone's
/// `ImportExportView`): a picked file is detected, asks for its password or its columns when it needs them,
/// then opens the review (`ImportReviewModel`); nothing is written until the review is accepted. A phone
/// backup (`.lgkm`) merges through the same sheet (sync rules: version vectors and tombstones kept, never a
/// wipe). Export writes an encrypted `.lgkm`, an Apple Passwords CSV or a CXF file of the chosen items to the
/// file chosen in the save panel; each asks for the master password before the file is saved, the CSV and the CXF file after
/// their plain-text warning (passkey private keys are read only once the master password was right).
@MainActor @Observable
final class ImportExportModel {
    // MARK: copy

    nonisolated static let title = String(localized: "Import & export")
    nonisolated static let intro = String(localized: "Bring passwords in from another password manager or a phone backup, or write a copy of this vault to a file. Nothing leaves this Mac unless you move the file.")
    nonisolated static let importHelp = String(localized: "Choose an export from Safari, Chrome, Edge, Brave, Firefox, Bitwarden, 1Password, LastPass, KeePass, Proton Pass or Dashlane, or any CSV file. You review every row before anything is saved.")
        + " " + String(localized: "NordPass, Keeper, Enpass and RoboForm exports work too.")
    nonisolated static let applePasswordsHelp = String(localized: "In the Passwords app, choose File › Export Data to Another App, then pick LocalGateKeys.")
    nonisolated static let restoreHelp = String(localized: "Restore a backup made on your phone (.lgkm). It is merged into this vault like a sync: nothing here is deleted unless the phone deleted it, and nothing newer is overwritten.")
    nonisolated static let exportIntro = String(localized: "Writes a copy of every login and exportable item in this vault to a file you choose. Nothing leaves this Mac unless you move the file.")
    nonisolated static let encryptedHelp = String(localized: "Every item, encrypted with a password you choose. Restore it on a phone or in the desktop app.")
    nonisolated static let passkeysNotInCSV = String(localized: "Passkeys can't go in a CSV file. Only website logins are exported.")
    /// Windows `ExportWarning.PLAINTEXT`, `SPREADSHEET` and `DELETE_AFTER` ("Bin" on the Mac).
    nonisolated static let csvWarning = String(localized: "This export stores every password, note and one-time password secret as plain text. Anyone who can read the file can read your passwords.\n\nDo not open the CSV in a spreadsheet application; values beginning with =, +, - or @ can be interpreted as formulas and the file may be cached in temporary locations.\n\nImport the file into the destination application right away, then delete it and empty the Bin. Cloud-synced folders and backups may keep copies.")
    nonisolated static let exportGateTitle = String(localized: "Exporting passwords")
    nonisolated static let cxfHelp = String(localized: "export.cxfHelpPlain", defaultValue: "Writes the items you choose to a file that other password managers can import (Credential Exchange format). The file is not encrypted.")
    /// The iPhone's CSV warning; the CXF file is plain text too.
    nonisolated static let cxfWarning = String(localized: "This file is not encrypted. Anyone who gets it can read every password in it.")
    nonisolated static let cxfPasskeyWarning = String(localized: "Passkey private keys are written as plain text too: anyone who can read the file can sign in with your passkeys.")
    nonisolated static let cxfDeleteAfter = String(localized: "Import the file into the destination app right away, then delete it. Cloud-synced folders and backups may keep copies.")
    nonisolated static let unknownFormatMessage = ImportError.unknownFormat.message
    nonisolated static let unreadableFile = String(localized: "That file could not be read.")
    nonisolated static let backupPasswordPrompt = String(localized: "Enter the backup password (it is used once and not stored):")
    /// Windows `phone_backup.py` messages.
    nonisolated static let wrongBackupPassword = String(localized: "Wrong password, or the file is damaged.")
    nonisolated static let sameDeviceMessage = String(localized: "This backup was made on this Mac, so there is nothing to restore.")
    /// The first preview line for a backup this Mac made (open point 2, like the iPhone).
    nonisolated static let ownBackupNote = String(localized: "importExportView.ownBackupAddsOnly.mac", defaultValue: "This backup was made on this Mac. Only items missing here are added; nothing here is changed or deleted.")
    nonisolated static let restoredMessage = String(localized: "Phone backup restored.")
    nonisolated static let staleMessage = String(localized: "The vault changed while importing. Try again.")
    nonisolated static func backupMessage(_ e: PhoneBackup.Error) -> String {
        switch e {
        case .tooLarge: String(localized: "This file is too large to be a phone backup.")
        case .notABackup: String(localized: "This is not a LocalGateKeys phone backup.")
        case .unsupportedVersion: String(localized: "This backup was made by a newer version of LocalGateKeys. Update the app and try again.")
        case .badKDF: String(localized: "This backup uses unsupported password-protection settings.")
        case .wrongPassword: wrongBackupPassword
        case .badPayload: String(localized: "The backup was opened but its contents are not valid.")
        }
    }

    /// Apple Passwords (Credential Exchange) needs macOS 26; the row is hidden below it.
    nonisolated static func showsApplePasswords(_ version: OperatingSystemVersion) -> Bool { version.majorVersion >= 26 }
    var showsApplePasswords: Bool { Self.showsApplePasswords(ProcessInfo.processInfo.operatingSystemVersion) }

    // MARK: state

    /// The file waiting for its password (an encrypted export or a phone backup).
    struct PasswordRequest: Identifiable, Equatable {
        let id = UUID()
        let fileName: String
        let prompt: String
        let isPhoneBackup: Bool
        var error: String?
    }

    /// A generic CSV waiting for its columns.
    struct MappingRequest: Identifiable, Equatable {
        let id = UUID()
        let fileName: String
        let header: [String]
        var mapping: GenericCSVMapping
    }

    /// A phone backup ready to restore: Windows' preview lines, then Restore.
    struct RestorePreview: Identifiable, Equatable {
        let id = UUID()
        let fileName: String
        let lines: [String]
    }

    private struct PendingFile {
        let name: String
        let data: Data
        let format: ImportFormat?
        /// The file the bytes came from: a different file with the same name is read again.
        var source: URL? = nil
    }

    private(set) var review: ImportReviewModel?
    /// The format label of the file under review.
    private(set) var reviewSource = ""
    var passwordRequest: PasswordRequest?
    var mappingRequest: MappingRequest?
    private(set) var restore: RestorePreview?
    /// What the last import wrote (feature pack §6.1), shown on the Import card until closed.
    private(set) var report: ImportReport?
    /// Recently deleted, for undoing an import (the window sets it; nil: no Undo).
    @ObservationIgnored var moveToTrash: (([String]) -> [String])?
    /// The last import or restore notice (or why it failed).
    var message: String?
    /// The last export notice (or why it failed).
    var exportMessage: String?
    private(set) var busy = false
    /// The CSV plain-text warning on screen.
    var confirmingCSV = false
    /// The CXF warnings and item list on screen.
    var choosingCXF = false
    /// What a CXF file can hold (titles only), loaded when its sheet opens.
    private(set) var cxfChoices: [VaultExporter.CXFChoice] = []
    /// Ids the CXF sheet starts with ticked (the item list's "Export selected"); taken once by the sheet.
    var cxfPreselected: Set<String> = []
    /// Why the chosen CXF items cannot be exported (shown in its sheet).
    var cxfMessage: String?
    /// The running export (tests wait on it).
    @ObservationIgnored private(set) var exportTask: Task<Bool, Never>?
    /// Credential Exchange token handed over by the Passwords app (memory only).
    private(set) var pendingExchangeToken: UUID?

    @ObservationIgnored private var pending: PendingFile?
    @ObservationIgnored private var backup: BackupPayload?
    /// Set only by the CSV warning plus the master password, used by one export.
    @ObservationIgnored private var csvAuthorised = false
    /// Set only by the master password, used by one encrypted export.
    @ObservationIgnored private var encryptedAuthorised = false
    /// Set only by the CXF warnings plus the master password, used by one CXF export.
    @ObservationIgnored private var cxfAuthorised = false
    /// Recently deleted: items a restored phone backup deletes land here (nil only in tests without local data).
    @ObservationIgnored private let local: (any LocalDataHosting)?

    @ObservationIgnored private let store: any ItemStore
    @ObservationIgnored private let isPro: () -> Bool
    @ObservationIgnored private let gate: StrictItemGate
    @ObservationIgnored private let fallbackDeviceID: () throws -> String
    @ObservationIgnored private let appVersion: String
    @ObservationIgnored private let licenseKeys: [String: [UInt8]]
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let random: any RandomSource
    @ObservationIgnored private let exchangeFetch: CredentialExchangeModel.Fetch?
    /// This Mac's attachment files: a backup carries its documents' files, a restore stores the backup's (format 2).
    @ObservationIgnored private let blobs: (any AttachmentBlobStore)?
    /// The removal watch file next to the vault (`SyncDependencies.watchFileURL`): a restored phone backup forgets it,
    /// as Leave does, so a removal notice for the vault as it was never erases the restored one (nil: none, tests).
    @ObservationIgnored private let removalWatch: URL?
    /// Runs after each write (reload the list, refresh Pro from the store).
    @ObservationIgnored var afterChange: () -> Void = {}

    init(store: any ItemStore, isPro: @escaping () -> Bool, gate: StrictItemGate,
         fallbackDeviceID: @escaping () throws -> String, appVersion: String = ImportExportModel.bundleVersion(),
         licenseKeys: [String: [UInt8]] = LicenseKeys.production, now: @escaping () -> Date = Date.init,
         random: any RandomSource = SystemRandomSource(), exchangeFetch: CredentialExchangeModel.Fetch? = nil,
         local: (any LocalDataHosting)? = nil, blobs: (any AttachmentBlobStore)? = nil, removalWatch: URL? = nil) {
        self.local = local
        self.blobs = blobs
        self.removalWatch = removalWatch
        self.store = store; self.isPro = isPro; self.gate = gate; self.fallbackDeviceID = fallbackDeviceID
        self.appVersion = appVersion; self.licenseKeys = licenseKeys; self.now = now; self.random = random
        self.exchangeFetch = exchangeFetch
    }

    /// `CFBundleShortVersionString` when it fits the backup's `app_version` (printable ASCII, 1-32), else "1.0".
    nonisolated static func bundleVersion(_ bundle: Bundle = .main) -> String {
        let v = bundle.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
        let ok = (1...32).contains(v.utf8.count) && v.utf8.allSatisfy { (0x20...0x7E).contains($0) }
        return ok ? v : "1.0"
    }

    private var exporter: VaultExporter {
        var exporter = VaultExporter(store: store, isPro: isPro, appVersion: appVersion, fallbackDeviceID: fallbackDeviceID,
                                     now: now, random: random, blobs: blobs)
        // Travel mode (feature pack §2): hidden items stay out of the unencrypted CSV and CXF files.
        exporter.leftOut = MacAccess.exportLeftOut
        return exporter
    }

    /// The line an unencrypted export adds while travel mode hides items; nil otherwise.
    private func travelNote() -> String? {
        guard let snap = try? store.load() else { return nil }
        let hidden = MacAccess.exportLeftOut(snap).count
        return hidden > 0 ? String(localized: "Travel mode is on: \(hidden) hidden items were left out of this file.") : nil
    }

    /// Drops everything held in memory (files, passwords asked for, the review): on lock and on Cancel.
    func reset() {
        pending = nil; backup = nil; review = nil; reviewSource = ""; passwordRequest = nil; mappingRequest = nil
        restore = nil; csvAuthorised = false; encryptedAuthorised = false; confirmingCSV = false
        cxfAuthorised = false; choosingCXF = false; cxfChoices = []; cxfMessage = nil
    }

    // MARK: import

    /// Reads the picked file (under its security scope) and starts the import: an `.lgkm` asks for its backup
    /// password; any other file is detected, then asks for a password or columns when needed, then opens the review.
    func importFile(url: URL) async {
        reset()
        message = nil
        let name = url.lastPathComponent
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let data: Data
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= ImportSource.maxArchiveBytes else { message = ImportError.tooLarge.message; return }
            data = try Data(contentsOf: url)
        } catch { message = Self.unreadableFile; return }
        if url.pathExtension.lowercased() == "lgkm" || Self.looksLikePhoneBackup(data) {
            pending = PendingFile(name: name, data: data, format: nil, source: url.standardizedFileURL)
            passwordRequest = PasswordRequest(fileName: name, prompt: Self.backupPasswordPrompt, isPhoneBackup: true)
            return
        }
        guard let format = ImportDetect.detect(data: data, filename: name) else {
            message = Self.unknownFormatMessage
            return
        }
        pending = PendingFile(name: name, data: data, format: format)
        if format == .generic {
            do {
                let header = try GenericCSV.header(from: data)
                mappingRequest = MappingRequest(fileName: name, header: header,
                                                mapping: GenericCSV.suggestMapping(header: header))
            } catch let e as ImportError { message = e.message; pending = nil } catch { message = Self.unreadableFile; pending = nil }
            return
        }
        await run(format: format, options: ImportOptions())
    }

    nonisolated static func looksLikePhoneBackup(_ data: Data) -> Bool {
        data.prefix(32).starts(with: Array(#"{"ciphertext":"#.utf8))
    }

    /// The password for the pending encrypted file or phone backup; a wrong one asks again.
    func submitPassword(_ password: String) async {
        guard let file = pending, let request = passwordRequest, !busy else { return }
        if request.isPhoneBackup {
            _ = await openBackup(file, password: password)
        } else if let format = file.format {
            await run(format: format, options: ImportOptions(password: password))
        }
    }

    /// The columns chosen for a generic CSV.
    func applyMapping(_ mapping: GenericCSVMapping) async {
        guard let file = pending, file.format == .generic, mappingRequest != nil else { return }
        await run(format: .generic, options: ImportOptions(mapping: mapping))
    }

    private func run(format: ImportFormat, options: ImportOptions) async {
        guard let file = pending else { return }
        busy = true
        defer { busy = false }
        let data = file.data
        let outcome = await Task.detached(priority: .userInitiated) { () -> Result<LGKCore.ImportResult, ImportError> in
            do { return .success(try ImportSource.candidates(from: data, format: format, options: options)) }
            catch let e as ImportError { return .failure(e) }
            catch { return .failure(.malformed(String(localized: "The file could not be imported."))) }
        }.value
        switch outcome {
        case .success(let result):
            passwordRequest = nil
            mappingRequest = nil
            pending = nil
            await openReview(result, format: format, data: data)
        case .failure(let error):
            if ImportReviewModel.asksPasswordAgain(error) {
                if passwordRequest != nil {
                    passwordRequest?.error = error.message
                } else {
                    passwordRequest = PasswordRequest(fileName: file.name, prompt: ImportReviewModel.passwordPrompt(for: format),
                                                      isPhoneBackup: false, error: error == .needsPassword ? nil : error.message)
                }
            } else if mappingRequest != nil, case .malformed = error {
                mappingRequest?.mapping = options.mapping ?? mappingRequest!.mapping
                message = error.message
            } else {
                passwordRequest = nil; mappingRequest = nil; pending = nil
                message = ImportReviewModel.message(for: error, format: format)
            }
        }
    }

    /// The review's rows are worked out off the main actor (`ImportReviewModel.make`).
    private func openReview(_ result: LGKCore.ImportResult, format: ImportFormat, data: Data? = nil) async {
        let source = data.map { ImportReviewModel.formatLabel(format, data: $0) } ?? ImportReviewModel.formatLabel(format)
        do {
            let snap = try store.load()
            let made = await ImportReviewModel.make(result: result, snapshot: snap,
                                                    freeSlots: ImportReviewModel.freeSlots(snapshot: snap, isPro: isPro()),
                                                    now: now, random: random)
            made.writeWaiting = Self.waitingWriter(local)
            review = made
            reviewSource = source
            review?.source = source.lowercased()
            review?.format = format
        } catch {
            message = String(localized: "The vault could not be read for the import.")
        }
    }

    /// Writes the reviewed rows (one commit) and closes the review.
    @discardableResult
    func commitReview() async -> ImportOutcome? {
        guard let review, !busy else { return nil }
        busy = true
        defer { busy = false }
        do {
            let out = try await review.commit(to: store)
            self.review = nil
            reviewSource = ""
            message = Self.summary(out, limitNote: review.limitNote)
            if let journal = review.journal { saveJournal(journal) }
            report = ImportUndo.report(review.journal, committed: (try? store.load()) ?? StoreSnapshot(),
                                       skipped: review.skipReasons, now: Int64(now().timeIntervalSince1970),
                                       picked: review.pickSummary, waiting: out.waiting)
            afterChange()
            return out
        } catch let e as ImportReviewError {
            message = e.message
        } catch LocalStoreError.stale {
            message = Self.staleMessage
        } catch {
            message = String(localized: "The import could not be saved.")
        }
        return nil
    }

    func cancelReview() { reset() }

    // MARK: Import report and undo (feature pack §6.1)

    func closeReport() { report = nil }

    struct WaitingListUnavailable: Error {}

    /// Where an import writes the ids that arrive waiting for Pro (contract 2026-12-01 L9): the Mac-local data,
    /// added to the list before the records are committed. Nil without local data: rows past the free places are
    /// then not imported, as before.
    static func waitingWriter(_ local: (any LocalDataHosting)?) -> (@MainActor ([String]) throws -> Void)? {
        guard let local else { return nil }
        return { ids in
            guard var data = local.localData else { throw WaitingListUnavailable() }
            data.lockedItems = data.lockedItems.adding(ids)
            try local.commitLocalData(data)
        }
    }

    /// Keeps the journal of the last import (one level: it replaces the one before) in the Mac-local data.
    private func saveJournal(_ journal: ImportJournal) {
        guard let local, var data = local.localData else { return }
        data.lastImport = journal
        try? local.commitLocalData(data)
    }

    /// The last import while it can still be undone (7 days) and Recently deleted is there to take its items.
    var undoableImport: ImportJournal? {
        guard moveToTrash != nil, let j = local?.localData?.lastImport,
              j.isUndoable(now: Int64(now().timeIntervalSince1970)) else { return nil }
        return j
    }

    /// Undoes the last import: what it added moves to Recently deleted, what it replaced gets its earlier version
    /// back, and anything changed since is kept. The journal is removed afterwards.
    func undoLastImport() {
        guard let local, let journal = undoableImport, let moveToTrash, !busy else { return }
        let outcome = ImportUndo.undo(journal, store: store, now: Int64(now().timeIntervalSince1970), moveToTrash: moveToTrash)
        if !outcome.failed, var data = local.localData {
            data.lastImport = nil
            try? local.commitLocalData(data)
        }
        if outcome.trashed + outcome.restored > 0 { afterChange() }
        report = nil
        message = ImportUndo.message(outcome)
    }

    /// Windows `import_summary_text`, shortened.
    nonisolated static func summary(_ o: ImportOutcome, limitNote: String) -> String {
        // UX audit 2026-11-18 #26: no "record(s)" or "row(s)"; counts after a colon need no plural forms.
        var text = String(localized: "import.summaryDone", defaultValue: "Import finished: \(o.created) new, \(o.updated) updated.")
        if o.skipped > 0 { text += " " + String(localized: "import.summarySkipped", defaultValue: "Left out because they were already here or could not be read: \(o.skipped).") }
        if let waiting = ImportReport.waitingLine(o.waiting) {
            text += " " + waiting
        } else if o.limited > 0 {
            text += " " + (limitNote.isEmpty ? String(localized: "import.summaryNeedPro", defaultValue: "Need Pro to import: \(o.limited).") : limitNote + ".")
        }
        return text
    }

    // MARK: Apple Passwords (Credential Exchange)

    /// The Passwords app opened the app with an export token; it is kept until the import runs.
    func receivedExchange(token: UUID) { pendingExchangeToken = token }

    /// Reads what the Passwords app handed over and opens the review. macOS 26 only.
    func importFromApplePasswords() async {
        guard showsApplePasswords || exchangeFetch != nil, let token = pendingExchangeToken, !busy else { return }
        reset()
        message = nil
        busy = true
        defer { busy = false }
        do {
            let r = try await (exchangeFetch ?? CredentialExchangeModel.liveFetch)(token)
            pendingExchangeToken = nil
            let skipped = r.unsupported > 0
                ? [ImportSkip(message: (r.unsupported == 1 ? String(localized: "1 item of an unsupported type were not imported.")
                    : String(localized: "\(r.unsupported) items of an unsupported type were not imported.")))]
                : []
            await openReview(LGKCore.ImportResult(candidates: r.candidates, skipped: skipped),
                             format: .cxf)
        } catch is CancellationError {
            return
        } catch CredentialExchangeModel.FetchError.unreadable {
            pendingExchangeToken = nil
            message = CredentialExchangeModel.unreadableMessage
        } catch {
            pendingExchangeToken = nil
            message = CredentialExchangeModel.exchangeFailedMessage
        }
    }

    // MARK: phone backup restore

    /// Opens the phone backup with its password and shows what restoring it does (the review sheet's restore
    /// step). Nothing is written until `commitRestore`. Returns the planned counts (created = new items,
    /// updated, skipped = unreadable, limited = held back by the free plan), or nil.
    @discardableResult
    func restorePhoneBackup(url: URL, password: String) async -> ImportOutcome? {
        if pending == nil || passwordRequest?.isPhoneBackup != true || pending?.source != url.standardizedFileURL {
            reset()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize else { message = Self.unreadableFile; return nil }
            guard size <= PhoneBackup.maxFileBytes else { message = Self.backupMessage(.tooLarge); return nil }
            guard let data = try? Data(contentsOf: url) else { message = Self.unreadableFile; return nil }
            pending = PendingFile(name: url.lastPathComponent, data: data, format: nil, source: url.standardizedFileURL)
            passwordRequest = PasswordRequest(fileName: url.lastPathComponent, prompt: Self.backupPasswordPrompt, isPhoneBackup: true)
        }
        guard let file = pending else { return nil }
        return await openBackup(file, password: password)
    }

    private func openBackup(_ file: PendingFile, password: String) async -> ImportOutcome? {
        guard !password.isEmpty else { passwordRequest?.error = String(localized: "Enter the backup password."); return nil }
        busy = true
        defer { busy = false }
        let data = file.data
        let opened = await Task.detached(priority: .userInitiated) { () -> Result<BackupPayload, PhoneBackup.Error> in
            do { return .success(try PhoneBackup.open(data, password: password)) }
            catch let e as PhoneBackup.Error { return .failure(e) }
            catch { return .failure(.notABackup) }
        }.value
        switch opened {
        case .failure(let e):
            if e == .wrongPassword { passwordRequest?.error = Self.backupMessage(e); return nil }
            reset()
            message = Self.backupMessage(e)
            return nil
        case .success(let payload):
            do {
                let (plan, own) = try self.plan(payload)
                backup = payload
                pending = nil
                passwordRequest = nil
                var lines = Self.previewLines(plan, own: own)
                if own != nil { lines.insert(Self.ownBackupNote, at: 0) }
                restore = RestorePreview(fileName: file.name, lines: lines)
                return ImportOutcome(created: plan.new, updated: plan.updated, skipped: plan.skipped, limited: plan.heldBack)
            } catch {
                reset()
                message = Self.restoreMessage(error)
                return nil
            }
        }
    }

    /// A backup this Mac made is restored add-only (`OwnBackupRestore`, open point 2): into a vault with data only
    /// the items missing here come back; nothing here is changed or deleted. Another device's backup merges as before.
    private func plan(_ payload: BackupPayload, snapshot: StoreSnapshot? = nil) throws -> (plan: PhoneRestorePlan, own: OwnBackupCounts?) {
        let snap = try snapshot ?? store.load()
        let device = try VaultExporter.deviceID(snapshot: snap, installID: fallbackDeviceID)
        let pro = isPro()
        let at = Int64(now().timeIntervalSince1970)
        let (restorable, own) = try OwnBackupRestore.restorable(payload, into: snap, device: device, now: at)
        // With local data, new items past the free places are restored waiting for Pro (contract 2026-12-01 L7).
        let plan = try PhoneBackup.restoreStates(restorable, into: snap, device: device, now: at,
                                                 freeSlots: ImportReviewModel.freeSlots(snapshot: snap, isPro: pro),
                                                 totpAllowed: pro, licenseKeys: licenseKeys, blobs: blobs,
                                                 waitHeld: local != nil)
        return (plan, own)
    }

    /// Merges the opened backup into the vault (planned again against the store as it is now; once more on a
    /// stale store). Never wipes: every item already here is kept unless the phone deleted it.
    @discardableResult
    func commitRestore() async -> ImportOutcome? {
        guard let payload = backup, restore != nil, !busy else { return nil }
        busy = true
        defer { busy = false }
        for attempt in 0..<2 {
            do {
                let snap = try store.load()
                // Documents restore only with their files: verify and store the backup's files first, then plan
                // again against this Mac's files alone, so a refused file leaves its document out.
                var stored = 0, refused = 0
                var (p, own) = try plan(payload, snapshot: snap)
                if !p.files.isEmpty, let blobs {
                    let result = PhoneBackup.storeFiles(p, into: blobs)
                    stored = result.stored
                    refused = result.refused.count
                }
                if !payload.files.isEmpty {
                    var withoutFiles = payload
                    withoutFiles.files = [:]
                    (p, own) = try plan(withoutFiles, snapshot: snap)
                }
                if p.changes { try commitMovingDeletionsToTrash(snap, p) }
                if let removalWatch { try? FileManager.default.removeItem(at: removalWatch) }   // the next folder run writes it again
                reset()
                var text = Self.restoredMessage + " " + Self.previewLines(p, done: true, own: own).joined(separator: " · ") + "."
                text += Self.fileLines(stored: stored, refused: refused, missing: max(0, p.filesMissing - refused))
                let unreadable = p.skipped
                if unreadable > 0 { text += String(localized: " \(unreadable) items this version cannot read were skipped.") }
                message = text
                afterChange()
                return ImportOutcome(created: p.new, updated: p.updated, skipped: p.skipped, limited: p.heldBack)
            } catch LocalStoreError.stale where attempt == 0 {
                continue
            } catch {
                message = Self.restoreMessage(error)
                return nil
            }
        }
        return nil
    }

    func cancelRestore() { reset() }

    /// Windows `vault_bridge`: remote deletes move records to the trash and never purge. Every live item the
    /// restore removes is saved to Recently deleted first, then the store is committed; a failed commit takes out
    /// only the rows it added (other saves made meanwhile stay), so an item is never lost from both.
    private func commitMovingDeletionsToTrash(_ snap: StoreSnapshot, _ p: PhoneRestorePlan) throws {
        let change = StoreChange(baseRevision: snap.revision, records: p.records, meta: p.meta, sync: snap.sync,
                                 bases: p.bases.map(StoreChange.Bases.set) ?? .keep,
                                 siblings: p.siblings.map(StoreChange.Siblings.set) ?? .keep)
        let at = Int64(now().timeIntervalSince1970)
        guard let local else {
            guard RemoteDeletes.trashRows(before: snap, records: p.records, meta: p.meta, now: at).isEmpty else {
                throw ImportExportModel.TrashUnavailable()
            }
            try store.commit(change)
            return
        }
        // Items restored waiting for Pro are listed before the records (contract 2026-12-01 L2 write order); a failed
        // commit takes those ids out again.
        var added: [String] = []
        if !p.waiting.isEmpty {
            guard var data = local.localData else { throw ImportExportModel.TrashUnavailable() }
            let listed = data.lockedItems.idSet
            added = p.waiting.filter { !listed.contains($0) }
            data.lockedItems = data.lockedItems.adding(added)
            try local.commitLocalData(data)
        }
        do {
            try RemoteDeletes.commit(change, before: snap, local: local, now: at) { try store.commit($0) }
        } catch {
            if !added.isEmpty, var back = local.localData {
                back.lockedItems = back.lockedItems.removing(Set(added))
                try? local.commitLocalData(back)
            }
            throw error
        }
    }

    struct TrashUnavailable: Error {}

    nonisolated static func restoreMessage(_ error: Error) -> String {
        switch error {
        case PhoneBackup.RestoreError.sameDevice: sameDeviceMessage
        case LocalStoreError.stale: String(localized: "Nothing was restored: the vault changed while restoring. Try again.")
        case is TrashUnavailable, is LocalDataError: String(localized: "Nothing was restored: Recently deleted couldn't be updated.")
        default: String(localized: "Nothing was restored: the vault could not be updated.")
        }
    }

    /// Windows `PhoneBackupService.preview` lines. `own`: a backup this Mac made, restored add-only (what it left alone).
    nonisolated static func previewLines(_ p: PhoneRestorePlan, done: Bool = false, own: OwnBackupCounts? = nil) -> [String] {
        var lines = [String(localized: "\(p.new) new items")]
        if let own {
            if own.alreadyHere > 0 { lines.append(String(localized: "\(own.alreadyHere) already here")) }
            if own.keptLocal > 0 { lines.append(String(localized: "\(own.keptLocal) items differ from the backup and were left unchanged")) }
        } else {
            lines.append(String(localized: "\(p.updated) items updated from the backup"))
            if !done { lines.append(String(localized: "\(p.unchanged) already up to date")) }
        }
        if p.deleted > 0 { lines.append(String(localized: "\(p.deleted) items moved to Recently deleted (deleted on the phone)")) }
        if !done, !p.files.isEmpty { lines.append(String(localized: "\(p.files.count) document files from the backup")) }
        if !done, p.filesMissing > 0 { lines.append(missingFilesLine(p.filesMissing, future: true)) }
        if !done, p.skipped > 0 { lines.append(String(localized: "\(p.skipped) items this version cannot read will be skipped")) }
        if let waiting = waitingLine(p.waiting.count) { lines.append(waiting.hasSuffix(".") ? String(waiting.dropLast()) : waiting) }
        if p.heldBack > 0 { lines.append(String(localized: "\(p.heldBack) items held back by the free plan's \(ItemLimit.freeItems)-item limit")) }
        if p.totpAsField > 0 { lines.append(String(localized: "\(p.totpAsField) 2FA keys kept as hidden fields (2FA codes need Pro)")) }
        return lines
    }

    /// "3 items restored to wait for Pro (the free plan uses 7)." (`phoneBackupWeb.itemsWaiting`); nil when none.
    nonisolated static func waitingLine(_ count: Int) -> String? {
        guard count > 0 else { return nil }
        let limit = ItemLimit.freeItems
        if count == 1 {
            return String(localized: "phoneBackupWeb.itemsWaiting.one",
                          defaultValue: "1 item restored to wait for Pro (the free plan uses \(limit)).")
        }
        return String(localized: "phoneBackupWeb.itemsWaiting.other",
                      defaultValue: "\(count) items restored to wait for Pro (the free plan uses \(limit)).")
    }

    /// Windows `_missing_text`.
    nonisolated static func missingFilesLine(_ count: Int, future: Bool) -> String {
        switch (count == 1, future) {
        case (true, true): String(localized: "1 document will not be restored: its file is not in this backup")
        case (true, false): String(localized: "1 document was not restored: its file is not in this backup")
        case (false, true): String(localized: "\(count) documents will not be restored: their files are not in this backup")
        case (false, false): String(localized: "\(count) documents were not restored: their files are not in this backup")
        }
    }

    /// The restore report's document file sentences (Windows `PhoneBackupService.commit`).
    nonisolated static func fileLines(stored: Int, refused: Int, missing: Int) -> String {
        var text = ""
        if stored > 0 { text += String(localized: " \(stored) document files restored.") }
        if refused > 0 { text += String(localized: " \(refused) document files were damaged and not restored.") }
        if missing > 0 { text += " " + missingFilesLine(missing, future: false) + "." }
        return text
    }

    // MARK: export

    /// Encrypted `.lgkm` export: checks the password, then asks for the master password, then the save panel.
    func requestEncryptedExport(password: String, confirmation: String, choose: @escaping @MainActor () -> URL?) -> Bool {
        guard checkBackupPassword(password, confirmation: confirmation) else { return false }
        let asked = gate.confirmMasterPassword(title: Self.exportGateTitle, action: String(localized: "Export encrypted backup")) { [weak self] in
            guard let self, let url = choose() else { return }
            self.encryptedAuthorised = true
            self.exportTask = Task { await self.exportEncrypted(to: url, password: password, confirmation: confirmation) }
        }
        if !asked { exportMessage = Self.promptBusyMessage }
        return asked
    }

    /// Another master password prompt is still open (the export was not started).
    nonisolated static let promptBusyMessage = String(localized: "Another password prompt is open. Finish it, then export again.")

    /// The backup password rules (at least 12 characters, both entries equal); `exportMessage` says what is wrong.
    func checkBackupPassword(_ password: String, confirmation: String) -> Bool {
        exportMessage = nil
        guard password.count >= VaultExporter.minPasswordLength else {
            exportMessage = String(localized: "Use at least \(VaultExporter.minPasswordLength) characters."); return false
        }
        guard password.utf8.elementsEqual(confirmation.utf8) else { exportMessage = String(localized: "The passwords don't match."); return false }
        return true
    }

    /// Seals every record (tombstones included) as an `LGKMBAK1` backup and writes it to `url`.
    @discardableResult
    func exportEncrypted(to url: URL, password: String, confirmation: String? = nil) async -> Bool {
        guard encryptedAuthorised else {
            exportMessage = String(localized: "Confirm your master password first.")
            return false
        }
        encryptedAuthorised = false
        exportMessage = nil
        busy = true
        defer { busy = false }
        do {
            let sealed = try await exporter.sealedBackup(password: password, confirmation: confirmation ?? password)
            try write(sealed.data, to: url)
            var text = String(localized: "Encrypted backup saved to \(url.lastPathComponent). It is encrypted with the password you chose.")
            if sealed.filesLeftOut > 0 { text += " " + VaultExporter.filesLeftOutMessage(sealed.filesLeftOut) }
            exportMessage = text
            return true
        } catch VaultExporter.Error.weakPassword {
            exportMessage = String(localized: "Use at least \(VaultExporter.minPasswordLength) characters.")
        } catch VaultExporter.Error.mismatch {
            exportMessage = String(localized: "The passwords don't match.")
        } catch LocalStoreError.stale {
            exportMessage = String(localized: "The vault changed while exporting. Try again.")
        } catch PhoneBackup.Error.tooLarge {
            // The sealed container is over PhoneBackup.maxFileBytes (the writer refuses it, as every reader would).
            exportMessage = Self.backupMessage(.tooLarge)
        } catch {
            exportMessage = String(localized: "The backup could not be created.")
        }
        return false
    }

    /// Shows the CSV plain-text warning.
    func requestCSVExport() { exportMessage = nil; confirmingCSV = true }

    /// The warning was accepted: the master password next, then the save panel, then the export.
    func acceptCSVWarning(choose: @escaping @MainActor () -> URL?) {
        confirmingCSV = false
        let asked = gate.confirmMasterPassword(title: Self.exportGateTitle, action: String(localized: "Export as CSV")) { [weak self] in
            guard let self else { return }
            guard let url = choose() else { return }
            self.csvAuthorised = true
            self.exportTask = Task { await self.exportCSV(to: url) }
        }
        if !asked { exportMessage = Self.promptBusyMessage }
    }

    /// Writes the Apple Passwords CSV; refused unless the warning and the master password came first (once).
    @discardableResult
    func exportCSV(to url: URL) async -> Bool {
        guard csvAuthorised else {
            exportMessage = String(localized: "Confirm the plain-text warning and your master password first.")
            return false
        }
        csvAuthorised = false
        do {
            try write(Data(try exporter.csvText().utf8), to: url)
            let saved = String(localized: "Saved \(url.lastPathComponent). The file is plain text: import it into the destination now, then delete it.")
            exportMessage = ([saved] + [travelNote(), exporter.leavesOutLockedTOTP() ? TwoFactorLock.leftOutNote : nil].compactMap { $0 }).joined(separator: "\n")
            return true
        } catch {
            exportMessage = String(localized: "The CSV file could not be created.")
            return false
        }
    }

    /// Lists the logins, notes and passkeys a CXF file can hold and shows the CXF warnings with that list.
    func requestCXFExport(preselect: Set<String> = []) {
        exportMessage = nil
        cxfMessage = nil
        cxfPreselected = preselect
        do { cxfChoices = try exporter.cxfChoices() } catch {
            cxfChoices = []
            exportMessage = VaultExporter.cxfFailedMessage
            return
        }
        choosingCXF = true
    }

    /// The sheet's Export: true when `ids` hold something a CXF file can carry, else `cxfMessage` says why
    /// (checked before the master password is asked; no private key is read).
    func checkCXFSelection(_ ids: [String]) -> Bool {
        cxfMessage = nil
        do {
            try exporter.cxfCheck(ids: ids)
            return true
        } catch let e as CXFExport.Failure {
            cxfMessage = VaultExporter.cxfFailure(e)
        } catch {
            cxfMessage = VaultExporter.cxfFailedMessage
        }
        return false
    }

    /// Once the sheet has closed: the master password, then the save panel, then the export of `ids` only.
    /// A wrong or cancelled master password (or a cancelled panel) writes nothing.
    func acceptCXFSelection(_ ids: [String], choose: @escaping @MainActor () -> URL?) {
        choosingCXF = false
        let asked = gate.confirmMasterPassword(title: Self.exportGateTitle, action: String(localized: "export.otherManager", defaultValue: "Export for another password manager")) { [weak self] in
            guard let self, let url = choose() else { return }
            self.cxfAuthorised = true
            self.exportTask = Task { await self.exportCXF(to: url, ids: ids) }
        }
        if !asked { exportMessage = Self.promptBusyMessage }
    }

    /// Writes the CXF file of `ids`; refused unless the warnings and the master password came first (once).
    /// Passkey private keys are read only here.
    @discardableResult
    func exportCXF(to url: URL, ids: [String]) async -> Bool {
        guard cxfAuthorised else {
            exportMessage = String(localized: "Confirm your master password first.")
            return false
        }
        cxfAuthorised = false
        exportMessage = nil
        do {
            let result = try exporter.cxfData(ids: ids)
            try write(result.data, to: url)
            let saved = String(localized: "Saved \(url.lastPathComponent). The file is plain text: import it into the destination now, then delete it.")
            exportMessage = ([saved] + result.diagnostics.map { VaultExporter.cxfDiagnostic($0) } + [travelNote()].compactMap { $0 })
                .joined(separator: "\n")
            return true
        } catch let e as CXFExport.Failure {
            exportMessage = VaultExporter.cxfFailure(e)
        } catch {
            exportMessage = VaultExporter.cxfFailedMessage
        }
        return false
    }

    /// Writes `data` to `url`, created owner-only (0600) from the start, so a plain-text export is never readable by
    /// other users of this Mac, not even briefly. A file already there is set to 0600 before it is emptied; a link is
    /// refused. A failed write removes the partial file.
    private func write(_ data: Data, to url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let fd = Darwin.open(url.path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteUnknown) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            guard fchmod(fd, 0o600) == 0, ftruncate(fd, 0) == 0 else { throw CocoaError(.fileWriteNoPermission) }
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
        } catch {
            try? handle.close()
            try? FileManager.default.removeItem(at: url)
            throw error
        }
    }

    static func cxfFileName(date: Date = Date()) -> String { VaultExporter.cxfFileName(date) }

    static func exportFileName(csv: Bool, date: Date = Date()) -> String {
        csv ? "LocalGateKeys-Export-\(VaultExporter.day(date)).csv" : "LocalGateKeys-Backup-\(VaultExporter.day(date)).lgkm"
    }

    #if DEBUG
    /// `LGK_MAC_IMPORT_PREVIEW=review|restore` (screenshots): fixed contents, nothing read or written.
    func showPreview(_ kind: String) {
        reset()
        if kind == "restore" {
            restore = RestorePreview(fileName: "LocalGateKeys-Backup-2026-10-24.lgkm",
                                     lines: ["6 new items", "2 items updated from the backup", "3 already up to date",
                                             "1 items removed (deleted on the phone)"])
            return
        }
        func login(_ title: String, _ host: String, _ user: String, _ pw: String) -> ImportCandidate {
            ImportCandidate(title: title, kind: .login(LoginFields(url: "https://\(host)/", username: user, password: pw,
                                                                  notes: "", otpauth: nil)))
        }
        let result = LGKCore.ImportResult(candidates: [
            login("Example Mail", "mail.example.com", "ada@example.com", "pw-1"),
            login("Shop", "shop.example.net", "ada", "pw-2"),
            login("Shop", "shop.example.net", "ada", "pw-3"),
            login("Bank", "bank.example.org", "ada.l", "pw-4"),
            ImportCandidate(title: "Wi-Fi at home", kind: .note(NoteFields(notes: "Router behind the door"))),
        ], skipped: [ImportSkip(row: 7, message: "Row 7: no password or notes; skipped.")])
        Task { await openReview(result, format: .bitwarden) }
    }
    #endif
}
