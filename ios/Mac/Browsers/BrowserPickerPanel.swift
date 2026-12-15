import SwiftUI
import AppKit
import Observation
import LGKCore
import AppSharedMac

/// The app's prompt for Chrome, Edge and Firefox (`BrowserPrompting`), in a floating panel styled like
/// `AgentApprovalPanel`: one list for logins, 2FA logins, identities and cards. A row with `requireMasterPassword`
/// asks for the master password through `StrictItemGate` (never Touch ID) before it is returned. Cancel, closing,
/// a lock or `timeout` without an answer return nil.
@MainActor @Observable
final class BrowserPickerPanel: BrowserPrompting {
    /// Shorter than the native host's 120 s reply timeout.
    nonisolated static let timeout: TimeInterval = 100

    struct Prompt: Identifiable {
        let id = UUID()
        let choices: [BrowserChoice]
        let origin: String
        let kind: BrowserChoice.Kind
        /// A yes/no question (title, message, the yes button) instead of a list: a save or a fill approval.
        var save: (title: String, message: String, button: String)? = nil
        /// A passkey question (title, message, the sign-in accounts; none for a create).
        var passkey: (title: String, message: String, accounts: [BrowserChoice])? = nil
    }

    private(set) var prompt: Prompt?
    /// The master-password prompt for a strict row (`gate.pending`).
    private(set) var gate: StrictItemGate?
    @ObservationIgnored private let lock: () -> MacLockModel?
    @ObservationIgnored private var continuation: CheckedContinuation<BrowserChoice?, Never>?
    @ObservationIgnored private var saveContinuation: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private var passkeyContinuation: CheckedContinuation<BrowserPasskeyAnswer, Never>?
    @ObservationIgnored private var window: NSPanel?
    /// Unlocked real vault and its generation (tests inject one).
    @ObservationIgnored private let session: () -> (unlocked: Bool, generation: Int)?
    @ObservationIgnored let saveTimeout: TimeInterval
    @ObservationIgnored private let showsWindow: Bool

    init(lock: @escaping () -> MacLockModel? = { MacAppEnvironment.lockState },
         session: (() -> (unlocked: Bool, generation: Int)?)? = nil,
         saveTimeout: TimeInterval = BrowserPickerPanel.timeout, showsWindow: Bool = true) {
        self.lock = lock
        self.session = session ?? {
            guard let lock = lock() else { return nil }
            return (lock.isUnlocked && !lock.isSecondSession, lock.sessionGeneration)
        }
        self.saveTimeout = saveTimeout
        self.showsWindow = showsWindow
    }

    func pick(_ choices: [BrowserChoice], origin: String, kind: BrowserChoice.Kind) async -> BrowserChoice? {
        guard prompt == nil, !choices.isEmpty, let lock = lock(), lock.isUnlocked else { return nil }
        let generation = lock.sessionGeneration
        let current = Prompt(choices: choices, origin: origin, kind: kind)
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(Self.timeout))
            if self?.prompt?.id == current.id { self?.finish(nil) }
        }
        let picked = await withCheckedContinuation { continuation in
            self.continuation = continuation
            prompt = current
            gate = StrictItemGate(passwords: lock)
            show()
        }
        timer.cancel()
        return lock.isUnlocked && lock.sessionGeneration == generation ? picked : nil
    }

    /// A row clicked: a strict row first confirms the master password.
    func choose(_ choice: BrowserChoice) async {
        guard let current = prompt, let gate, gate.pending == nil else { return }
        if choice.requireMasterPassword {
            let action = String(localized: "browser.picker.confirm", defaultValue: "Fill \(choice.label) in \(current.origin)")
            guard await gate.confirmMasterPassword(title: choice.label, action: action) else { return }
        }
        guard prompt?.id == current.id else { return }
        finish(choice)
    }

    /// The master-password prompt alone, for one strict login the page already picked.
    func confirm(_ choice: BrowserChoice, origin: String) async -> Bool {
        guard prompt == nil, let lock = lock(), lock.isUnlocked else { return false }
        let generation = lock.sessionGeneration
        let gate = StrictItemGate(passwords: lock)
        let current = Prompt(choices: [choice], origin: origin, kind: choice.kind)
        prompt = current
        self.gate = gate
        show()
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(Self.timeout))
            if self?.prompt?.id == current.id { gate.cancel() }
        }
        let action = String(localized: "browser.picker.confirm", defaultValue: "Fill \(choice.label) in \(origin)")
        let confirmed = await gate.confirmMasterPassword(title: choice.label, action: action)
        timer.cancel()
        if prompt?.id == current.id { finish(nil) }
        return confirmed && lock.isUnlocked && lock.sessionGeneration == generation
    }

    /// A browser save: Save or Cancel in this panel. One prompt at a time (shared with `pick` and `confirm`), so a
    /// second request gets false at once; `saveTimeout`, a lock or a profile switch meanwhile are a no.
    func confirmSave(title: String, message: String) async -> Bool {
        await ask(title: title, message: message, button: String(localized: "Save"))
    }

    /// A fill approval (2FA code, identity, card): the same one-prompt slot, timeout and re-check as a save.
    func approve(title: String, message: String) async -> Bool {
        await ask(title: title, message: message,
                  button: String(localized: "browser.fill.button", defaultValue: "Fill"))
    }

    private func ask(title: String, message: String, button: String) async -> Bool {
        guard prompt == nil, let before = session(), before.unlocked else { return false }
        let current = Prompt(choices: [], origin: "", kind: .login, save: (title, message, button))
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(self?.saveTimeout ?? Self.timeout))
            if self?.prompt?.id == current.id { self?.finish(nil) }
        }
        let saved = await withCheckedContinuation { continuation in
            saveContinuation = continuation
            prompt = current
            if showsWindow { show() }
        }
        timer.cancel()
        guard saved, let after = session() else { return false }
        return after.unlocked && after.generation == before.generation
    }

    /// A passkey create or sign-in: the same one-prompt slot, timeout and re-check as a save.
    func passkey(title: String, message: String, accounts: [BrowserChoice]) async -> BrowserPasskeyAnswer {
        guard prompt == nil, let before = session(), before.unlocked else { return .cancel }
        let current = Prompt(choices: [], origin: "", kind: .login, passkey: (title, message, accounts))
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(self?.saveTimeout ?? Self.timeout))
            if self?.prompt?.id == current.id { self?.finish(nil) }
        }
        let answer = await withCheckedContinuation { continuation in
            passkeyContinuation = continuation
            prompt = current
            if showsWindow { show() }
        }
        timer.cancel()
        guard let after = session(), after.unlocked, after.generation == before.generation else { return .cancel }
        return answer
    }

    /// The passkey prompt's answer.
    func answerPasskey(_ answer: BrowserPasskeyAnswer) {
        guard prompt?.passkey != nil else { return }
        let waiting = passkeyContinuation
        passkeyContinuation = nil
        prompt = nil
        window?.orderOut(nil)
        waiting?.resume(returning: answer)
    }

    /// Touch ID when it is on for routine actions; otherwise (or when it cannot be used) the master password here.
    func verifyUser(reason: String) async -> Bool {
        guard prompt == nil, let lock = lock(), lock.isUnlocked, !lock.isSecondSession else { return false }
        let generation = lock.sessionGeneration
        if lock.routineTouchIDEnabled {
            do {
                try await lock.verifyWithTouchID(reason: reason)
                return lock.isUnlocked && lock.sessionGeneration == generation
            } catch is CancellationError {
                return false
            } catch {}
        }
        guard prompt == nil else { return false }
        let gate = StrictItemGate(passwords: lock)
        let current = Prompt(choices: [], origin: "", kind: .login)
        prompt = current
        self.gate = gate
        show()
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(Self.timeout))
            if self?.prompt?.id == current.id { gate.cancel() }
        }
        let confirmed = await gate.confirmMasterPassword(title: reason, action: reason)
        timer.cancel()
        if prompt?.id == current.id { finish(nil) }
        return confirmed && lock.isUnlocked && lock.sessionGeneration == generation
    }

    /// The save prompt's answer (Save or Cancel).
    func answerSave(_ save: Bool) {
        guard prompt?.save != nil else { return }
        let waiting = saveContinuation
        saveContinuation = nil
        prompt = nil
        window?.orderOut(nil)
        waiting?.resume(returning: save)
    }

    func cancel() { finish(nil) }

    func cancelPrompt() { if prompt != nil { finish(nil) } }

    /// Locking drops the prompt on screen (nil).
    func lockReset() { if prompt != nil { finish(nil) } }

    private func finish(_ choice: BrowserChoice?) {
        let waiting = continuation
        continuation = nil
        let saving = saveContinuation
        saveContinuation = nil
        saving?.resume(returning: false)
        let passkeyWaiting = passkeyContinuation
        passkeyContinuation = nil
        passkeyWaiting?.resume(returning: .cancel)
        prompt = nil
        gate?.cancel()
        gate = nil
        window?.orderOut(nil)
        waiting?.resume(returning: choice)
    }

    /// Shows the app (the unlock screen) and waits up to `timeout` for the unlock.
    func unlock() async -> Bool {
        guard let lock = lock() else { return false }
        if lock.isUnlocked { return true }
        QuickAccessBridge.activate()
        let deadline = Date().addingTimeInterval(Self.timeout)
        while Date() < deadline {
            try? await Task.sleep(for: .milliseconds(250))
            if Task.isCancelled { return false }
            if lock.isUnlocked { return !lock.isSecondSession }
        }
        return false
    }

    private func show() {
        let panel = window ?? makePanel()
        window = panel
        panel.center()
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    private func makePanel() -> NSPanel {
        let panel = BrowserKeyPanel(contentRect: NSRect(x: 0, y: 0, width: 420, height: 320),
                                    styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isMovableByWindowBackground = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        let host = NSHostingController(rootView: BrowserPickerCard(panel: self).macThemed())
        host.sizingOptions = [.preferredContentSize]
        panel.contentViewController = host
        return panel
    }
}

/// A titled panel that takes key focus (the master password field) without a close button.
private final class BrowserKeyPanel: NSPanel {
    override var canBecomeKey: Bool { true }
}

struct BrowserPickerCard: View {
    let panel: BrowserPickerPanel
    @State private var password = ""
    @Environment(\.macTheme) private var theme

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let prompt = panel.prompt, let save = prompt.save {
                Text(verbatim: save.title).font(.system(size: 15, weight: .semibold))
                Text(verbatim: save.message).font(.system(size: 12.5)).foregroundStyle(theme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button(String(localized: "Cancel")) { panel.answerSave(false) }.keyboardShortcut(.cancelAction)
                    Button { panel.answerSave(true) } label: { Text(verbatim: save.button) }.keyboardShortcut(.defaultAction)
                }
            } else if let prompt = panel.prompt, let passkey = prompt.passkey {
                Text(verbatim: passkey.title).font(.system(size: 15, weight: .semibold))
                Text(verbatim: passkey.message).font(.system(size: 12.5)).foregroundStyle(theme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                if !passkey.accounts.isEmpty {
                    ScrollView {
                        VStack(spacing: 4) {
                            ForEach(passkey.accounts) { choice in
                                Button { panel.answerPasskey(.approve(choice.entryID)) } label: { row(choice) }
                                    .buttonStyle(.plain)
                            }
                        }
                    }
                    .frame(maxHeight: 240)
                }
                HStack {
                    Button(String(localized: "browser.passkey.useBrowser", defaultValue: "Use browser")) {
                        panel.answerPasskey(.browser)
                    }
                    Spacer()
                    Button(String(localized: "Cancel")) { panel.answerPasskey(.cancel) }.keyboardShortcut(.cancelAction)
                    if passkey.accounts.isEmpty {
                        Button(String(localized: "Save")) { panel.answerPasskey(.approve(nil)) }.keyboardShortcut(.defaultAction)
                    }
                }
            } else if let prompt = panel.prompt {
                // No rows: the passkey's user verification (its reason as the heading).
                Text(verbatim: prompt.choices.isEmpty ? (panel.gate?.pending?.title ?? "") : title(prompt.kind))
                    .font(.system(size: 15, weight: .semibold))
                Text(verbatim: prompt.origin).font(.system(size: 12)).foregroundStyle(theme.textMuted).lineLimit(1)
                if let pending = panel.gate?.pending {
                    Text(verbatim: pending.action).font(.system(size: 12.5)).foregroundStyle(theme.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                    SecureField(String(localized: "Master password"), text: $password).glassField().onSubmit(submit)
                    if let message = panel.gate?.message {
                        Text(message).font(.system(size: 12.5)).foregroundStyle(theme.danger)
                    }
                    HStack {
                        Spacer()
                        Button(String(localized: "Cancel")) { panel.gate?.cancel() }.keyboardShortcut(.cancelAction)
                        Button(String(localized: "Continue"), action: submit)
                            .disabled(password.isEmpty || panel.gate?.busy == true)
                    }
                } else {
                    ScrollView {
                        VStack(spacing: 4) {
                            ForEach(prompt.choices) { choice in
                                Button { Task { await panel.choose(choice) } } label: { row(choice) }
                                    .buttonStyle(.plain)
                            }
                        }
                    }
                    .frame(maxHeight: 280)
                    HStack {
                        Spacer()
                        Button(String(localized: "Cancel")) { panel.cancel() }.keyboardShortcut(.cancelAction)
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 420, alignment: .leading)
        .macMaterial(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .foregroundStyle(theme.text)
        // The panel is reused: a password typed into a prompt that was cancelled or timed out never carries over.
        .onChange(of: panel.gate?.pending?.id) { _, _ in password = "" }
        .onChange(of: panel.prompt?.id) { _, _ in password = "" }
    }

    private func row(_ choice: BrowserChoice) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: choice.label.isEmpty ? choice.username : choice.label)
                    .font(.system(size: 13, weight: .medium)).lineLimit(1)
                let second = choice.detail ?? choice.username
                if !second.isEmpty {
                    Text(verbatim: second).font(.system(size: 12)).foregroundStyle(theme.textMuted).lineLimit(1)
                }
            }
            Spacer()
            if choice.requireMasterPassword { Image(systemName: "lock.fill").foregroundStyle(theme.textMuted) }
            if choice.favorite { Image(systemName: "star.fill").foregroundStyle(theme.accent) }
        }
        .padding(.vertical, 6).padding(.horizontal, 8)
        .contentShape(Rectangle())
    }

    private func title(_ kind: BrowserChoice.Kind) -> String {
        switch kind {
        case .login: String(localized: "browser.picker.login", defaultValue: "Choose a login to fill")
        case .totp: String(localized: "browser.picker.totp", defaultValue: "Choose a login for the code")
        case .identity: String(localized: "browser.picker.identity", defaultValue: "Choose an identity to fill")
        case .card: String(localized: "browser.picker.card", defaultValue: "Choose a card to fill")
        }
    }

    private func submit() {
        let typed = password
        password = ""
        Task { await panel.gate?.submit(typed) }
    }
}
