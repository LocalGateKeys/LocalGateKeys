import SwiftUI
import AppSharedMac

/// The login detail's Recovery codes, Custom fields and Password history sections (Windows detail panel).
/// Everything secret is masked until revealed through `LoginExtrasModel` (strict logins: master password
/// each time); copies go through `MacClipboard` concealed.
struct LoginExtrasSections: View {
    let item: VaultItem
    @Bindable var model: LoginExtrasModel
    let gate: StrictItemGate
    let clipboard: MacClipboard
    let store: (any ItemStore)?
    let onCopied: (String) -> Void
    let onSaved: () -> Void
    let onRevealed: () -> Void
    @Environment(\.macTheme) private var theme

    private var strict: Bool { StrictItemGate.isStrict(item) }
    private var revealedHere: Bool { model.itemID == item.id }

    var body: some View {
        recoverySection
        customFieldsSection
        historySection
        if revealedHere, let error = model.error {
            Text(error).font(.system(size: 12.5)).foregroundStyle(theme.danger).padding(.top, 6)
        }
    }

    // MARK: recovery codes

    @ViewBuilder private var recoverySection: some View {
        SectionLabel(String(localized: "Recovery codes"))
        if revealedHere, model.codes != nil {
            ForEach(Array((model.codes ?? []).indices), id: \.self) { i in
                HStack(spacing: 10) {
                    TextField("Code", text: codeBinding(i)).textFieldStyle(.roundedBorder)
                        .font(.system(size: 13, design: .monospaced))
                    CopyButton(label: String(localized: "Recovery code")) {
                        let code = codeBinding(i).wrappedValue
                        guard !code.isEmpty else { return }
                        gate.releaseCopy(item, action: String(localized: "Copy recovery code")) { limit in
                            clipboard.copy(code, concealed: true, limit: limit); onCopied(String(localized: "Recovery code"))
                        }
                    }
                    Button {
                        if model.codes?.indices.contains(i) == true { model.codes?.remove(at: i) }
                    } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.plain).foregroundStyle(theme.textMuted).help("Remove this code")
                }
                .padding(.vertical, 3)
            }
            HStack(spacing: 12) {
                Button("Add code") { model.codes?.append("") }
                    .buttonStyle(.plain).foregroundStyle(theme.link)
                    .disabled((model.codes?.count ?? 0) >= LoginExtrasModel.maxRecoveryCodes)
                Spacer()
                Button("Hide") { model.codes = nil }.buttonStyle(PillButtonStyle(primary: false))
                Button("Save codes") {
                    guard let store else { return }
                    model.saveCodes(item, store: store, clock: SystemClock(), gate: gate, onSaved: onSaved)
                }
                .buttonStyle(PillButtonStyle(primary: false)).disabled(store == nil)
            }
            .padding(.vertical, 6)
        } else {
            HStack(spacing: 12) {
                Text(LoginExtrasModel.recoveryText(item)).foregroundStyle(theme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("Reveal") { model.revealCodes(item, gate: gate, onRevealed: onRevealed) }
                    .buttonStyle(PillButtonStyle(primary: false))
            }
            .padding(.vertical, 6)
        }
    }

    /// Row `i` of the revealed codes. Every read and write checks the index, so a row SwiftUI still draws after
    /// a code was removed reads "" and writes nothing instead of going past the end of the list.
    private func codeBinding(_ i: Int) -> Binding<String> {
        Binding(get: {
            guard let codes = model.codes, codes.indices.contains(i) else { return "" }
            return codes[i]
        }, set: { value in
            guard model.codes?.indices.contains(i) == true else { return }
            model.codes?[i] = value
        })
    }

    // MARK: custom fields

    /// Read only (contract 2026-11-18 F5b): a login's custom fields are edited in one place on the Mac, the item editor
    /// (`MacEditorView`, through `EditorModel`), so this section only shows, reveals and copies them.
    @ViewBuilder private var customFieldsSection: some View {
        SectionLabel(String(localized: "Custom fields"))
        if revealedHere, let revealed = model.fields {
            ForEach(revealed) { field in
                KeyValueRow(label: field.name) {
                    Text(field.value).font(.system(size: 14, design: field.hidden ? .monospaced : .default))
                        .textSelection(.disabled).lineLimit(1).truncationMode(.middle)
                } actions: {
                    CopyButton(label: field.name.isEmpty ? String(localized: "Value") : field.name) {
                        let value = field.value
                        let action = field.name.isEmpty ? String(localized: "Copy value") : String(localized: "Copy \(field.name)")
                        if field.hidden {
                            gate.releaseCopy(item, action: action) { limit in clipboard.copy(value, concealed: true, limit: limit); onCopied(field.name) }
                        } else {
                            // Same copy-once path as the other copies; a copy-once item's visible value is
                            // cleared after the short limit like its secrets.
                            gate.releaseCopy(item, action: action) { limit in
                                clipboard.copy(value, concealed: limit != nil, limit: limit); onCopied(field.name)
                            }
                        }
                    }
                }
            }
        } else if strict {
            Text(LoginExtrasModel.customFieldsLockedText).foregroundStyle(theme.textMuted).padding(.vertical, 6)
        } else {
            ForEach(Array(LoginExtrasModel.customFields(of: item).enumerated()), id: \.offset) { _, field in
                KeyValueRow(label: field.name) {
                    if field.hidden {
                        Text("••••••••").font(.system(size: 14, design: .monospaced))
                    } else {
                        Text(field.value).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    }
                } actions: {
                    CopyButton(label: field.name) {
                        if field.hidden {
                            gate.releaseCopy(item, action: String(localized: "Copy \(field.name)"), routine: true) { limit in
                                clipboard.copy(field.value, concealed: true, limit: limit); onCopied(field.name)
                            }
                        } else {
                            gate.releaseCopy(item, action: String(localized: "Copy \(field.name)")) { limit in
                                clipboard.copy(field.value, concealed: limit != nil, limit: limit); onCopied(field.name)
                            }
                        }
                    }
                }
            }
        }
        HStack(spacing: 12) {
            Text(LoginExtrasModel.customFieldsHelp).font(.system(size: 12)).foregroundStyle(theme.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if revealedHere && model.fields != nil {
                Button("Hide") { model.fields = nil }.buttonStyle(.plain).foregroundStyle(theme.link)
            } else if strict || LoginExtrasModel.customFields(of: item).contains(where: { $0.hidden }) {
                Button("Reveal") { model.revealFields(item, gate: gate, onRevealed: onRevealed) }
                    .buttonStyle(.plain).foregroundStyle(theme.link)
            }
        }
        .padding(.vertical, 6)
    }

    // MARK: password history

    @ViewBuilder private var historySection: some View {
        let rows = LoginExtrasModel.history(of: item)
        SectionLabel(String(localized: "Password history"))
        if rows.isEmpty {
            Text(LoginExtrasModel.historyEmptyText).foregroundStyle(theme.textMuted).padding(.vertical, 6)
        }
        ForEach(Array(rows.prefix(LoginExtrasModel.maxHistory).enumerated()), id: \.offset) { i, row in
            let shown = revealedHere && model.historyShown(i)
            KeyValueRow(label: Self.date(row.changedAt)) {
                Text(shown ? row.password : "••••••••••••").font(.system(size: 14, design: .monospaced))
                    .lineLimit(1).truncationMode(.middle).textSelection(.disabled)
            } actions: {
                Button(shown ? String(localized: "Hide") : String(localized: "Show")) {
                    if shown { model.hideHistory(i) } else { model.showHistory(i, of: item, gate: gate, onRevealed: onRevealed) }
                }
                .buttonStyle(.plain).foregroundStyle(theme.link)
                CopyButton(label: String(localized: "Previous password")) {
                    gate.releaseCopy(item, action: String(localized: "Copy previous password"), routine: true) { limit in
                        clipboard.copy(row.password, concealed: true, limit: limit); onCopied(String(localized: "Previous password"))
                    }
                }
            }
        }
    }

    /// "12 Mar 2026"; unknown dates show as "Earlier".
    static func date(_ at: Int64) -> String {
        guard at > 0 else { return String(localized: "Earlier") }
        return Date(timeIntervalSince1970: TimeInterval(at)).formatted(.dateTime.day().month(.abbreviated).year())
    }
}
