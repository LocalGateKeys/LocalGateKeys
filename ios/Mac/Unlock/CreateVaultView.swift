import SwiftUI

/// First run: choose the master password (twice) and optionally Touch ID.
struct CreateVaultView: View {
    @Bindable var model: MacLockModel
    @Bindable var session: MacProfileSession
    let touchIDAvailable: Bool
    @Environment(\.macTheme) private var theme
    @State private var password = ""
    @State private var confirm = ""
    @State private var touchID = false

    var body: some View {
        LockPanel(title: String(localized: "Create your vault"), subtitle: String(localized: "Choose a master password. It opens your vault on this Mac.")) {
            ProfileHeader(session: session)
            SecureField("Master password", text: $password).glassField().disabled(model.isBusy)
            if !password.isEmpty { MacStrengthMeter(level: GeneratorStrength.estimate(password: password)) }
            SecureField("Confirm master password", text: $confirm).glassField().disabled(model.isBusy)
                .onSubmit(submit)
            if touchIDAvailable {
                Toggle("Unlock with Touch ID", isOn: $touchID)
                    .toggleStyle(.switch).foregroundStyle(theme.text).disabled(model.isBusy)
            }
            Text(Self.hintText)
                .font(.caption).foregroundStyle(theme.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            MessageLine(text: model.message)
            Button(action: submit) {
                if model.isBusy { ProgressView().controlSize(.small).tint(theme.onAccent) } else { Text("Create vault") }
            }
            .buttonStyle(AccentButtonStyle())
            .keyboardShortcut(.defaultAction)
            .disabled(model.isBusy || password.isEmpty || confirm.isEmpty)
            LockScreenLinks(session: session)
        }
    }

    /// The minimum length (the one `MacVault` enforces) and what happens if the password is forgotten. The recovery
    /// phrase is a setup step that can be skipped, so it is offered, not promised.
    static var hintText: String {
        String(localized: "Use at least \(MacVault.minPasswordLength) characters. If you forget it, only a recovery phrase can open the vault. You can make one in the setup steps that follow.")
    }

    private func submit() {
        guard !model.isBusy, !password.isEmpty, !confirm.isEmpty else { return }
        let (p, c, t) = (password, confirm, touchID)
        Task { await model.create(password: p, confirm: c, touchID: t) }
    }
}

/// A live 4-segment strength bar with its label (`GeneratorStrength.estimate`, a rough guide only).
struct MacStrengthMeter: View {
    let level: GeneratorStrength.Level
    @Environment(\.macTheme) private var theme

    private var colour: Color {
        switch level {
        case .weak: theme.danger
        case .fair: theme.warning
        case .strong, .veryStrong: theme.success
        }
    }

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 3) {
                ForEach(0..<4, id: \.self) { i in
                    Capsule().fill(i < level.segments ? colour : theme.chip).frame(height: 4)
                }
            }
            Text(String(localized: "Strength: \(level.label)"))
                .font(.system(size: 12)).foregroundStyle(theme.textMuted)
                .fixedSize()
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(String(localized: "Strength: \(level.label)"))
    }
}
