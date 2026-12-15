import SwiftUI
import AppSharedMac

/// The import review (Windows import review, `ImportReviewModel`): one row per record with what will happen
/// to it (Add, Skip, Replace, Merge, Keep both; "Needs Pro" past the free slots), the summary and the
/// messages, then Import. Passwords are never shown. A phone backup restore uses the same sheet with
/// Windows' preview lines and Restore (it merges like a sync and never wipes the vault).
struct ImportReviewSheet: View {
    let model: ImportExportModel
    private let review: ImportReviewModel?
    private let restore: ImportExportModel.RestorePreview?
    @Environment(\.macTheme) private var theme

    init(model: ImportExportModel, review: ImportReviewModel) {
        self.model = model; self.review = review; self.restore = nil
    }

    init(model: ImportExportModel, restore: ImportExportModel.RestorePreview) {
        self.model = model; self.review = nil; self.restore = restore
    }

    static let footer = String(localized: "Nothing is written until you choose Import. Replace and merge keep the previous password in encrypted history. Protect and delete the source file afterwards.")
    static let restoreFooter = String(localized: "The backup is merged into this vault like a sync: items only on this Mac stay, and an item changed on this Mac since the backup keeps its newer version.")

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: restore == nil ? "square.and.arrow.down" : "iphone.and.arrow.forward")
                    .font(.system(size: 20)).foregroundStyle(theme.accent)
                Text(restore == nil ? String(localized: "Review import") : String(localized: "Restore phone backup")).font(.system(size: 19, weight: .semibold))
            }
            if let review { ReviewRows(model: model, review: review) }
            if let restore { restoreBody(restore) }
        }
        .padding(22)
        .frame(width: 640)
        .background(WashBackground())
        .foregroundStyle(theme.text)
    }

    private func restoreBody(_ preview: ImportExportModel.RestorePreview) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(preview.fileName).font(.system(size: 12)).foregroundStyle(theme.textMuted)
            VStack(alignment: .leading, spacing: 6) {
                ForEach(preview.lines, id: \.self) { line in
                    HStack(spacing: 8) {
                        Circle().fill(theme.accent).frame(width: 5, height: 5)
                        Text(line).font(.system(size: 13))
                    }
                }
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous).strokeBorder(theme.panelBorder))
            Text(Self.restoreFooter).font(.callout).foregroundStyle(theme.textMuted).fixedSize(horizontal: false, vertical: true)
            if let m = model.message { Text(m).font(.system(size: 12.5)).foregroundStyle(theme.warning) }
            HStack {
                Button("Cancel") { model.cancelRestore() }.buttonStyle(GlassButtonStyle()).keyboardShortcut(.cancelAction)
                Spacer()
                Button(model.busy ? String(localized: "Restoring…") : String(localized: "Restore")) { Task { await model.commitRestore() } }
                    .buttonStyle(AccentButtonStyle()).keyboardShortcut(.defaultAction).disabled(model.busy)
            }
        }
    }
}

/// The review rows, summary and buttons (observes the review model's decisions).
private struct ReviewRows: View {
    let model: ImportExportModel
    @ObservedObject var review: ImportReviewModel
    @State private var showingMessages = false
    /// The import-conflict panel is open (spec 2026-11-21-import-conflicts).
    @State private var showingConflicts = false
    @Environment(\.macTheme) private var theme

    var body: some View {
        if showingConflicts {
            ConflictPanel(review: review) { showingConflicts = false }
        } else {
            rowsBody
        }
    }

    /// Logins with different passwords: a card above the rows with Review and Use newest for all.
    private var conflictCard: some View {
        HStack(spacing: 12) {
            Image(systemName: "key.fill").font(.system(size: 16)).foregroundStyle(theme.warning).frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(ImportReviewModel.conflictTitle(review.conflicts.count)).font(.system(size: 13, weight: .semibold))
                Text(ImportReviewModel.conflictSubtitle).font(.system(size: 12)).foregroundStyle(theme.textMuted)
            }
            Spacer(minLength: 8)
            Button(ImportReviewModel.useNewestForAllLabel) { review.useNewestForAll() }
                .buttonStyle(PillButtonStyle(primary: false))
            Button("Review") { showingConflicts = true }
                .buttonStyle(PillButtonStyle(primary: true))
                .accessibilityIdentifier("import-conflicts-review")
        }
        .controlSize(.small)
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous).strokeBorder(theme.panelBorder))
    }

    private var rowsBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(String(localized: "\(model.reviewSource) · \(review.rows.count) records. Local only; nothing is written until you choose Import. New records default to Add; duplicates and conflicts default to Skip (Keep both saves the imported copy too). Passwords are never shown here."))
                .font(.system(size: 12.5)).foregroundStyle(theme.textMuted).fixedSize(horizontal: false, vertical: true)
            if !review.conflicts.isEmpty { conflictCard }
            HStack(spacing: 8) {
                Button("Add all new") { setAll { $0.base == .new ? .create : nil } }
                Button("Skip all") { setAll { _ in .skip } }
                Button("Keep both for duplicates") { setAll { $0.base != .new && !$0.isSkippedSource ? .keepBoth : nil } }
            }
            .buttonStyle(PillButtonStyle(primary: false)).controlSize(.small)
            ScrollView {
                let listed = review.listedRows
                LazyVStack(spacing: 0) {
                    ForEach(listed) { row in
                        if row.id != listed.first?.id { Rectangle().fill(theme.line).frame(height: 1) }
                        rowView(row)
                    }
                }
            }
            .frame(minHeight: 160, maxHeight: 340)
            .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous).strokeBorder(theme.panelBorder))
            if let header = review.freePlanHeader {
                Text(header).font(.system(size: 12.5)).fixedSize(horizontal: false, vertical: true)
            }
            Text(review.summary).font(.system(size: 13, weight: .medium))
            if !review.issues.isEmpty {
                DisclosureGroup("Messages (\(review.issues.count))", isExpanded: $showingMessages) {
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(Array(review.issues.enumerated()), id: \.offset) { _, line in
                            Text("• " + line).font(.system(size: 12)).foregroundStyle(theme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.system(size: 12.5))
            }
            Text(ImportReviewSheet.footer).font(.callout).foregroundStyle(theme.textMuted).fixedSize(horizontal: false, vertical: true)
            if let m = model.message { Text(m).font(.system(size: 12.5)).foregroundStyle(theme.warning) }
            HStack {
                Button("Cancel") { model.cancelReview() }.buttonStyle(GlassButtonStyle()).keyboardShortcut(.cancelAction)
                Spacer()
                Button(model.busy ? String(localized: "Importing…") : String(localized: "Import")) { Task { await model.commitReview() } }
                    .buttonStyle(AccentButtonStyle()).keyboardShortcut(.defaultAction)
                    .disabled(model.busy || !review.writesAnything)
            }
        }
    }

    private func setAll(_ pick: (ImportRow) -> ImportDecision?) {
        review.setAll(pick)
    }

    private func rowView(_ row: ImportRow) -> some View {
        HStack(spacing: 12) {
            Image(systemName: Self.icon(row.kind)).foregroundStyle(theme.textMuted).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.title.isEmpty ? String(localized: "Untitled") : row.title).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                Text(Self.detail(row)).font(.system(size: 11.5)).foregroundStyle(theme.textMuted).lineLimit(1)
            }
            Spacer(minLength: 8)
            HStack(spacing: 4) {
                if row.limited && review.importsWaiting {
                    Image(systemName: "lock.fill").accessibilityHidden(true)
                }
                Text(Self.statusLabel(row, waits: review.importsWaiting))
            }
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(row.limited ? theme.warning : theme.textMuted)
            .padding(.horizontal, 8).padding(.vertical, 2).background(theme.chip, in: Capsule())
            let options = Self.options(for: row)
            // A row that waits for Pro is imported, so it keeps its choices (contract 2026-12-01 L9).
            if options.count > 1 && (!row.limited || review.importsWaiting) {
                Picker("", selection: Binding(get: { row.decision }, set: { review.set($0, for: row.id) })) {
                    ForEach(options, id: \.label) { option in Text(option.label).tag(option.decision) }
                }
                .labelsHidden().frame(width: 120)
            } else {
                Text(review.stateText(row)).font(.system(size: 12)).foregroundStyle(theme.textMuted)
                    .frame(width: 120, alignment: .leading)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 7)
    }

    struct Option { let label: String; let decision: ImportDecision }

    /// The decisions Windows offers a row (`ImportPlan.set_decision` refuses the rest).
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

/// The import conflicts as two panes (spec 2026-11-21-import-conflicts, Windows and Mac): the logins with different
/// passwords on the left (a check mark once decided), the chosen one on the right with one radio row per password
/// (newest pre-selected), the history note and Keep this one / Keep both / Skip (vault logins only). Passwords show
/// masked until Show and are never logged.
private struct ConflictPanel: View {
    @ObservedObject var review: ImportReviewModel
    let onDone: () -> Void
    @State private var selected = 0
    /// The option chosen per group before Keep this one (otherwise the group's current pick).
    @State private var choices: [Int: Int] = [:]
    /// Options shown in clear, as [group id, option id]; cleared on every decision and when the panel closes.
    @State private var revealed: Set<[Int]> = []
    @Environment(\.macTheme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(ImportReviewModel.conflictTitle(review.conflicts.count)).font(.system(size: 14, weight: .semibold))
                Spacer()
                Button(ImportReviewModel.useNewestForAllLabel) { review.useNewestForAll() }
                    .buttonStyle(PillButtonStyle(primary: false)).controlSize(.small)
            }
            HStack(alignment: .top, spacing: 12) {
                groupList.frame(width: 200)
                if review.conflicts.indices.contains(selected) {
                    chooser(review.conflicts[selected])
                }
            }
            .frame(height: 360)
            HStack {
                Spacer()
                Button("Done") { revealed = []; onDone() }
                    .buttonStyle(AccentButtonStyle()).keyboardShortcut(.defaultAction)
            }
        }
        .onAppear { if let g = review.conflicts.first(where: { !$0.decided }) { selected = g.id } }
        .onDisappear { revealed = [] }
    }

    private var groupList: some View {
        ScrollView {
            LazyVStack(spacing: 2) {
                ForEach(review.conflicts) { group in
                    Button { selected = group.id; revealed = [] } label: {
                        HStack(spacing: 8) {
                            avatar(group, size: 24)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(OriginLabel.friendly(group.origin)).font(.system(size: 12.5, weight: .semibold)).lineLimit(1)
                                if !group.username.isEmpty {
                                    Text(group.username).font(.system(size: 11.5)).foregroundStyle(theme.textMuted).lineLimit(1)
                                }
                            }
                            Spacer(minLength: 4)
                            if group.decided {
                                Image(systemName: "checkmark").font(.system(size: 11, weight: .bold)).foregroundStyle(theme.accent)
                            }
                        }
                        .padding(.horizontal, 8).padding(.vertical, 6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(group.id == selected ? theme.selection : Color.clear,
                                    in: RoundedRectangle(cornerRadius: MacTheme.radiusField, style: .continuous))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(group.id == selected ? .isSelected : [])
                }
            }
            .padding(6)
        }
        .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous).strokeBorder(theme.panelBorder))
    }

    private func chooser(_ group: ImportConflictGroup) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                avatar(group, size: 32)
                VStack(alignment: .leading, spacing: 1) {
                    Text(OriginLabel.friendly(group.origin)).font(.system(size: 14, weight: .semibold)).lineLimit(1)
                    Text([group.username, ImportReviewModel.foundIn(group.places)].filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.system(size: 11.5)).foregroundStyle(theme.textMuted).lineLimit(1)
                }
            }
            Text(ImportReviewModel.chooserHeading).font(.system(size: 13, weight: .semibold))
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(group.options) { option in
                        if option.id != group.options.first?.id { Rectangle().fill(theme.line).frame(height: 1) }
                        optionRow(group, option)
                    }
                }
            }
            .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous).strokeBorder(theme.panelBorder))
            Text(ImportReviewModel.historyNote).font(.system(size: 11.5)).foregroundStyle(theme.textMuted)
            Spacer(minLength: 0)
            HStack(spacing: 8) {
                Button(ImportReviewModel.keepThisOne) { decide(.pick(choice(group)), group) }
                    .buttonStyle(AccentButtonStyle())
                    .accessibilityIdentifier("import-conflict-keep")
                Button(ImportReviewModel.keepBothLabel) { decide(.keepBoth, group) }.buttonStyle(GlassButtonStyle())
                if group.hasVault {
                    Button(ImportReviewModel.skipLabel) { decide(.skip, group) }.buttonStyle(GlassButtonStyle())
                }
                Spacer(minLength: 4)
                Text(ImportReviewModel.position(group.id + 1, of: review.conflicts.count))
                    .font(.system(size: 11.5)).foregroundStyle(theme.textMuted)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func optionRow(_ group: ImportConflictGroup, _ option: ImportConflictOption) -> some View {
        let isChosen = choice(group) == option.id
        let key = [group.id, option.id]
        let shown = revealed.contains(key)
        return HStack(spacing: 10) {
            Button { choices[group.id] = option.id } label: {
                HStack(spacing: 10) {
                    Image(systemName: isChosen ? "largecircle.fill.circle" : "circle")
                        .font(.system(size: 14)).foregroundStyle(isChosen ? theme.accent : theme.textMuted)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(shown ? option.password : ImportReviewModel.masked(option.password))
                            .font(.system(size: 12.5, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        Text(review.optionLine(option)).font(.system(size: 11.5)).foregroundStyle(theme.textMuted).lineLimit(1)
                    }
                    Spacer(minLength: 6)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isChosen ? .isSelected : [])
            Button(shown ? String(localized: "Hide") : String(localized: "Show")) {
                if shown { revealed.remove(key) } else { revealed.insert(key) }
            }
            .buttonStyle(PillButtonStyle(primary: false)).controlSize(.small)
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
    }

    @ViewBuilder
    private func avatar(_ g: ImportConflictGroup, size: CGFloat) -> some View {
        if let item = VaultItem(id: "import-conflict-\(g.id)",
                                record: ["kind": .string("web"), "label": .string(g.title),
                                         "scope": .object(["origin": .string(g.origin)])]) {
            ItemLogo(item: item, size: size)
        }
    }

    /// The selected option of `group`: the one clicked here, else the group's pick (the newest by default).
    private func choice(_ group: ImportConflictGroup) -> Int {
        if let c = choices[group.id] { return c }
        if case .pick(let o) = group.decision { return o }
        return 0
    }

    /// Applies the decision and moves on to the next group not decided yet.
    private func decide(_ d: ImportConflictDecision, _ group: ImportConflictGroup) {
        review.setConflict(d, for: group.id)
        revealed = []
        if let next = review.conflicts.first(where: { !$0.decided && $0.id != group.id }) { selected = next.id }
    }
}
