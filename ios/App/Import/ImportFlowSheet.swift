import SwiftUI
import AppShared

/// The import steps after a file is picked (the Mac's password prompt, `GenericMappingSheet` and
/// `ImportReviewSheet`, in one iPhone sheet): the file's password, then a generic CSV's columns, then the review.
struct ImportFlowSheet: View {
    let model: ImportExportModel

    var body: some View {
        NavigationStack {
            Group {
                if let report = model.report {
                    ImportReportForm(model: model, report: report)
                } else if let restore = model.restore {
                    RestorePreviewForm(model: model, preview: restore)
                } else if let review = model.review {
                    ImportReviewList(model: model, review: review)
                } else if let request = model.mappingRequest {
                    ImportMappingForm(model: model, request: request)
                } else if let request = model.passwordRequest {
                    ImportPasswordForm(model: model, request: request)
                }
            }
            .scrollContentBackground(.hidden)
            .lgkAuroraBackground()
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

/// What arrived (feature pack §6.1): counts read back from the vault, what was not imported, and Undo.
private struct ImportReportForm: View {
    let model: ImportExportModel
    let report: ImportReport
    @Environment(\.phoneTrash) private var trash
    @State private var confirmingUndo = false

    var body: some View {
        Form {
            Section {
                ForEach(report.counts, id: \.kind) { Text(ImportReport.countLine($0)) }
                if let line = ImportReport.pickedLine(report.picked) { Text(line) }
            } footer: {
                Text(ImportReport.checkHint)
            }
            .listRowBackground(Palette.groupSurface)
            if !report.skipped.isEmpty {
                Section {
                    ForEach(report.skipped, id: \.reason) { Text(ImportReport.skipLine($0)) }
                } header: {
                    Text(ImportReport.skippedHeader(report.skipped.reduce(0) { $0 + $1.count }))
                }
                .listRowBackground(Palette.groupSurface)
            }
            if report.canUndo, trash != nil {
                Section {
                    Button(ImportReport.undoLabel, role: .destructive) { confirmingUndo = true }
                } footer: {
                    Text(ImportReport.undoHelp)
                }
                .listRowBackground(Palette.groupSurface)
            }
        }
        .navigationTitle(ImportReport.title)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) { Button("Done") { model.closeReport() } }
        }
        .confirmationDialog(ImportReport.undoLabel, isPresented: $confirmingUndo, titleVisibility: .visible) {
            Button(ImportReport.undoLabel, role: .destructive) { model.undoLastImport(trash: trash) }
            Button("Cancel", role: .cancel) {}
        }
    }
}

/// Asks for the export's password (Bitwarden password-protected JSON, KeePass `.kdbx`); a wrong one asks again.
/// The field is cleared after each try and when the sheet closes.
private struct ImportPasswordForm: View {
    let model: ImportExportModel
    let request: ImportExportModel.PasswordRequest
    @State private var password = ""

    var body: some View {
        Form {
            Section {
                SecureField(request.isPhoneBackup ? String(localized: "Backup password") : String(localized: "File password"), text: $password)
                    .textContentType(.password)
                    .submitLabel(.go)
                    .onSubmit(submit)
            } header: {
                Text(request.fileName)
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text(request.prompt)
                    if let error = request.error { Text(error).foregroundStyle(Palette.warning) }
                }
            }
            .listRowBackground(Palette.groupSurface)
            if model.busy {
                HStack(spacing: 12) {
                    ProgressView()
                    Text("Opening the file…").foregroundStyle(Palette.secondaryText)
                }
                .listRowBackground(Palette.groupSurface)
            }
        }
        .disabled(model.busy)
        .navigationTitle("Password")
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { password = ""; model.reset() }.disabled(model.busy)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Open", action: submit).disabled(password.isEmpty || model.busy)
            }
        }
        .onDisappear { password = "" }
    }

    private func submit() {
        let p = password
        password = ""
        guard !p.isEmpty else { return }
        Task { await model.submitPassword(p) }
    }
}

/// A phone backup opened with its password: what restoring it does (the Mac's restore step), then Restore.
/// Nothing is written before Restore.
private struct RestorePreviewForm: View {
    let model: ImportExportModel
    let preview: ImportExportModel.RestorePreview

    static let footer = String(localized: "The backup is merged into this vault like a sync: nothing here is deleted unless the backup deleted it, and nothing newer is overwritten. Items it deletes move to Recently deleted.")

    var body: some View {
        Form {
            Section {
                ForEach(Array(preview.lines.enumerated()), id: \.offset) { _, line in Text(line) }
            } header: {
                Text(preview.fileName)
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text(Self.footer)
                    if let m = model.message { Text(m).foregroundStyle(Palette.warning) }
                }
            }
            .listRowBackground(Palette.groupSurface)
            if model.busy {
                HStack(spacing: 12) {
                    ProgressView()
                    Text("Restoring…").foregroundStyle(Palette.secondaryText)
                }
                .listRowBackground(Palette.groupSurface)
            }
        }
        .disabled(model.busy)
        .navigationTitle("Restore backup")
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { model.cancelRestore() }.disabled(model.busy)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Restore") { Task { await model.commitRestore() } }.disabled(model.busy)
            }
        }
    }
}

/// The column step for a generic CSV (`GenericCSV.suggestMapping` prefilled). A password or notes column is required.
private struct ImportMappingForm: View {
    let model: ImportExportModel
    let request: ImportExportModel.MappingRequest
    @State private var mapping: GenericCSVMapping

    init(model: ImportExportModel, request: ImportExportModel.MappingRequest) {
        self.model = model; self.request = request
        _mapping = State(initialValue: request.mapping)
    }

    static let intro = String(localized: "This CSV file isn't from a password manager LocalGateKeys knows. Choose which column holds each field.")
    static let fields: [(label: String, path: WritableKeyPath<GenericCSVMapping, Int?>)] = [
        (String(localized: "Title"), \.title), (String(localized: "Website"), \.url), (String(localized: "Username"), \.username), (String(localized: "Password"), \.password),
        (String(localized: "Notes"), \.notes), (String(localized: "One-time password"), \.totp),
    ]

    var body: some View {
        Form {
            Section {
                ForEach(Self.fields, id: \.label) { field in
                    Picker(field.label, selection: binding(field.path)) {
                        Text("Not in this file").tag(-1)
                        ForEach(Array(request.header.enumerated()), id: \.offset) { i, name in
                            Text(name.isEmpty ? String(localized: "Column \(i + 1)") : name).tag(i)
                        }
                    }
                }
            } header: {
                Text(request.fileName)
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text(Self.intro)
                    if mapping.password == nil && mapping.notes == nil {
                        Text("Choose the password column (or a notes column).").foregroundStyle(Palette.warning)
                    }
                    if let m = model.message { Text(m).foregroundStyle(Palette.warning) }
                }
            }
            .listRowBackground(Palette.groupSurface)
        }
        .disabled(model.busy)
        .navigationTitle("Choose columns")
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { model.reset() }.disabled(model.busy)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Continue") {
                    let chosen = mapping   // captured before the Task runs
                    Task { await model.applyMapping(chosen) }
                }
                .disabled(model.busy || (mapping.password == nil && mapping.notes == nil))
            }
        }
    }

    private func binding(_ path: WritableKeyPath<GenericCSVMapping, Int?>) -> Binding<Int> {
        Binding(get: { mapping[keyPath: path] ?? -1 }, set: { mapping[keyPath: path] = $0 < 0 ? nil : $0 })
    }
}

/// The review (the Mac's `ImportReviewSheet`): one row per record with what will happen to it (Add, Skip,
/// Replace, Merge, Keep both; "Needs Pro" past the free slots), the summary and the messages, then Import.
/// Passwords are never shown.
private struct ImportReviewList: View {
    let model: ImportExportModel
    @ObservedObject var review: ImportReviewModel
    @State private var showingMessages = false

    static let footer = String(localized: "Nothing is written until you choose Import. Replace and merge keep the previous password in encrypted history. Delete the export file from Files afterwards.")

    var body: some View {
        List {
            Section {
                Text("\(model.reviewSource) · \(review.rows.count) records. New records default to Add; duplicates and conflicts default to Skip (Keep both saves the imported copy too).")
                    .font(.footnote).foregroundStyle(Palette.secondaryText)
                Menu("Change all") {
                    Button("Add all new") { setAll { $0.base == .new ? .create : nil } }
                    Button("Skip all") { setAll { _ in .skip } }
                    Button("Keep both for duplicates") { setAll { $0.base != .new && !$0.isSkippedSource ? .keepBoth : nil } }
                }
                .foregroundStyle(Palette.accentText)
            }
            .listRowBackground(Palette.groupSurface)
            if !review.conflicts.isEmpty {
                // Import conflicts (spec 2026-11-21): logins with different passwords are chosen as groups.
                Section {
                    NavigationLink {
                        ImportConflictList(review: review)
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "key.fill").foregroundStyle(Palette.warning).frame(width: 22)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(ImportReviewModel.conflictTitle(review.conflicts.count)).fontWeight(.semibold)
                                Text(ImportReviewModel.conflictSubtitle).font(.footnote).foregroundStyle(Palette.secondaryText)
                            }
                        }
                        .foregroundStyle(Palette.text)
                    }
                    .accessibilityIdentifier("import-conflicts-card")
                }
                .listRowBackground(Palette.groupSurface)
            }
            Section {
                ForEach(review.listedRows) { row in rowView(row) }
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if let header = review.freePlanHeader { Text(header) }
                    Text(review.summary).fontWeight(.medium)
                    Text(Self.footer)
                    if let m = model.message { Text(m).foregroundStyle(Palette.warning) }
                }
            }
            .listRowBackground(Palette.groupSurface)
            if !review.issues.isEmpty {
                Section {
                    DisclosureGroup("Messages (\(review.issues.count))", isExpanded: $showingMessages) {
                        ForEach(Array(review.issues.enumerated()), id: \.offset) { _, line in
                            Text(line).font(.footnote).foregroundStyle(Palette.secondaryText)
                        }
                    }
                }
                .listRowBackground(Palette.groupSurface)
            }
        }
        .navigationTitle("Review import")
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { model.cancelReview() }.disabled(model.busy)
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(model.busy ? String(localized: "Importing…") : String(localized: "Import")) { Task { await model.commitReview() } }
                    .disabled(model.busy || !review.writesAnything)
            }
        }
    }

    private func setAll(_ pick: (ImportRow) -> ImportDecision?) {
        review.setAll(pick)
    }

    private func rowView(_ row: ImportRow) -> some View {
        HStack(spacing: 12) {
            Image(systemName: Self.icon(row.kind)).foregroundStyle(Palette.secondaryText).frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.title.isEmpty ? String(localized: "Untitled") : row.title).lineLimit(1)
                Text(Self.detail(row)).font(.footnote).foregroundStyle(Palette.secondaryText).lineLimit(2)
                HStack(spacing: 4) {
                    if row.limited && review.importsWaiting {
                        Image(systemName: "lock.fill").accessibilityHidden(true)
                    }
                    Text(Self.statusLabel(row, waits: review.importsWaiting))
                }
                .font(.caption)
                .foregroundStyle(row.limited ? Palette.warning : Palette.secondaryText)
            }
            Spacer(minLength: 8)
            let options = Self.options(for: row)
            // A row that waits for Pro is imported, so it keeps its choices (contract 2026-12-01 L9).
            if options.count > 1 && (!row.limited || review.importsWaiting) {
                Picker("", selection: Binding(get: { row.decision }, set: { review.set($0, for: row.id) })) {
                    ForEach(options, id: \.label) { option in Text(option.label).tag(option.decision) }
                }
                .labelsHidden().pickerStyle(.menu)
            } else {
                Text(review.stateText(row)).font(.footnote).foregroundStyle(Palette.secondaryText)
            }
        }
        .foregroundStyle(Palette.text)
    }

    struct Option { let label: String; let decision: ImportDecision }

    /// The decisions Windows offers a row (`ImportReviewModel.set` refuses the rest); as on the Mac.
    static func options(for row: ImportRow) -> [Option] {
        if row.isSkippedSource { return [] }
        if row.base == .new { return [Option(label: String(localized: "Add"), decision: .create), Option(label: String(localized: "Skip"), decision: .skip)] }
        var out = [Option(label: String(localized: "Skip"), decision: .skip)]
        if let t = row.targetID, !row.inImportDuplicate, row.kind != .passkey {
            out += [Option(label: String(localized: "Replace"), decision: .replace(t)), Option(label: String(localized: "Merge"), decision: .merge(t))]
        }
        if row.kind != .passkey { out.append(Option(label: String(localized: "Keep both"), decision: .keepBoth)) }
        return out
    }

    /// `waits`: rows past the free places are imported and wait for Pro.
    static func statusLabel(_ row: ImportRow, waits: Bool = false) -> String {
        switch row.status {
        case .new: String(localized: "New")
        case .duplicate: row.inImportDuplicate ? String(localized: "Repeated in file") : String(localized: "Already here")
        case .conflict: String(localized: "Different password")
        case .limited: waits ? ImportReviewModel.waitsForProLabel : String(localized: "Needs Pro")
        case .skipped: String(localized: "Unreadable")
        }
    }

    static func detail(_ row: ImportRow) -> String {
        if case .skipped(let m) = row.base { return m }
        let parts = [row.origin.isEmpty ? "" : OriginLabel.friendly(row.origin), row.username].filter { !$0.isEmpty }
        return parts.isEmpty ? row.kind.rawValue.capitalized : parts.joined(separator: " · ")
    }

    static func icon(_ kind: ImportDraft.Kind) -> String {
        switch kind {
        case .login: "globe"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .passkey: "person.badge.key"
        }
    }
}

/// The site's icon (or initial) for an import conflict group, as the vault list shows a login.
private struct ImportConflictAvatar: View {
    let group: ImportConflictGroup
    var size: CGFloat = 36

    var body: some View {
        if let item = VaultItem(id: "import-conflict-\(group.id)",
                                record: ["kind": .string("web"), "label": .string(group.title),
                                         "scope": .object(["origin": .string(group.origin)])]) {
            ItemAvatar(item: item, size: size)
        }
    }

    static func site(_ g: ImportConflictGroup) -> String { OriginLabel.friendly(g.origin) }
}

/// "Needs your choice" (spec 2026-11-21-import-conflicts): one row per login with different passwords (a check
/// mark once decided), then "Use newest for all".
private struct ImportConflictList: View {
    @ObservedObject var review: ImportReviewModel

    var body: some View {
        List {
            Section {
                ForEach(review.conflicts) { group in
                    NavigationLink {
                        ImportConflictChooser(review: review, start: group.id)
                    } label: {
                        HStack(spacing: 12) {
                            ImportConflictAvatar(group: group, size: 36)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(ImportConflictAvatar.site(group)).lineLimit(1)
                                Text(Self.detail(group)).font(.footnote).foregroundStyle(Palette.secondaryText).lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            if group.decided {
                                Image(systemName: "checkmark").foregroundStyle(Palette.accentText)
                            }
                        }
                        .foregroundStyle(Palette.text)
                    }
                }
            }
            .listRowBackground(Palette.groupSurface)
            Section {
                Button(ImportReviewModel.useNewestForAllLabel) { review.useNewestForAll() }
                    .foregroundStyle(Palette.accentText)
            }
            .listRowBackground(Palette.groupSurface)
        }
        .scrollContentBackground(.hidden)
        .lgkAuroraBackground()
        .navigationTitle(ImportReviewModel.needsYourChoice)
    }

    /// "ada@example.com · 2 passwords".
    static func detail(_ g: ImportConflictGroup) -> String {
        let count = ImportReviewModel.passwordCount(g.options.count)
        return g.username.isEmpty ? count : g.username + " · " + count
    }
}

/// One conflict group at a time: which password is current (newest pre-selected), the history note, Keep this one,
/// Keep both, Skip (vault logins only) and "1 of N". A decision moves on to the next group; after the last one the
/// list comes back. Passwords show masked until Show and are never logged.
private struct ImportConflictChooser: View {
    @ObservedObject var review: ImportReviewModel
    @State private var index: Int
    /// The option chosen per group before Keep this one (otherwise the group's current pick).
    @State private var choices: [Int: Int] = [:]
    /// Options shown in clear, as [group id, option id]; cleared on every decision and when the page closes.
    @State private var revealed: Set<[Int]> = []
    @Environment(\.dismiss) private var dismiss

    init(review: ImportReviewModel, start: Int) {
        _review = ObservedObject(wrappedValue: review)
        _index = State(initialValue: start)
    }

    var body: some View {
        List {
            if review.conflicts.indices.contains(index) {
                content(review.conflicts[index])
            }
        }
        .scrollContentBackground(.hidden)
        .lgkAuroraBackground()
        .navigationTitle(ImportReviewModel.needsYourChoice)
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear { revealed = [] }
        // Never in clear text while the screen is recorded, mirrored or shared (as the detail screen does).
        .onChange(of: ScreenCaptureMonitor.shared.isCaptured, initial: true) { _, captured in if captured { revealed = [] } }
    }

    @ViewBuilder
    private func content(_ group: ImportConflictGroup) -> some View {
        Section {
            VStack(spacing: 6) {
                ImportConflictAvatar(group: group, size: 64)
                Text(ImportConflictAvatar.site(group)).font(.title3.weight(.semibold)).multilineTextAlignment(.center)
                if !group.username.isEmpty {
                    Text(group.username).foregroundStyle(Palette.secondaryText).multilineTextAlignment(.center)
                }
                Text(ImportReviewModel.foundIn(group.places)).font(.footnote).foregroundStyle(Palette.secondaryText)
            }
            .foregroundStyle(Palette.text)
            .frame(maxWidth: .infinity)
            .listRowBackground(Color.clear)
        }
        Section {
            ForEach(group.options) { option in optionRow(group, option) }
        } header: {
            Text(ImportReviewModel.chooserHeading)
        } footer: {
            Text(ImportReviewModel.historyNote)
        }
        .listRowBackground(Palette.groupSurface)
        Section {
            VStack(spacing: 12) {
                Button { decide(.pick(choice(group)), group) } label: {
                    Text(ImportReviewModel.keepThisOne).fontWeight(.semibold).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).tint(Palette.accent).foregroundStyle(Palette.onAccent)
                .controlSize(.large)
                .accessibilityIdentifier("import-conflict-keep")
                Button(ImportReviewModel.keepBothLabel) { decide(.keepBoth, group) }
                    .buttonStyle(.borderless).foregroundStyle(Palette.accentText)
                if group.hasVault {
                    Button(ImportReviewModel.skipLabel) { decide(.skip, group) }
                        .buttonStyle(.borderless).foregroundStyle(Palette.accentText)
                }
                Text(ImportReviewModel.position(index + 1, of: review.conflicts.count))
                    .font(.footnote).foregroundStyle(Palette.secondaryText)
            }
            .frame(maxWidth: .infinity)
            .listRowBackground(Color.clear)
        }
    }

    private func optionRow(_ group: ImportConflictGroup, _ option: ImportConflictOption) -> some View {
        let selected = choice(group) == option.id
        let key = [group.id, option.id]
        let captured = ScreenCaptureMonitor.shared.isCaptured
        let shown = revealed.contains(key) && !captured
        return HStack(spacing: 12) {
            Button { choices[group.id] = option.id } label: {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(shown ? option.password : ImportReviewModel.masked(option.password))
                            .font(.body.monospaced()).lineLimit(1).truncationMode(.middle)
                            .privacySensitive()
                        Text(review.optionLine(option)).font(.footnote).foregroundStyle(Palette.secondaryText)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: "checkmark").foregroundStyle(Palette.accentText).opacity(selected ? 1 : 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(selected ? .isSelected : [])
            Button(shown ? String(localized: "Hide") : String(localized: "Show")) {
                if shown { revealed.remove(key) } else { revealed.insert(key) }
            }
            .disabled(captured)
            .buttonStyle(.borderless).font(.footnote).foregroundStyle(Palette.accentText)
        }
        .foregroundStyle(Palette.text)
    }

    /// The selected option of `group`: the one tapped here, else the group's pick (the newest by default).
    private func choice(_ group: ImportConflictGroup) -> Int {
        if let c = choices[group.id] { return c }
        if case .pick(let o) = group.decision { return o }
        return 0
    }

    private func decide(_ d: ImportConflictDecision, _ group: ImportConflictGroup) {
        review.setConflict(d, for: group.id)
        revealed = []
        if index + 1 < review.conflicts.count { index += 1 } else { dismiss() }
    }
}
