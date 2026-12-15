import SwiftUI
import LGKCore
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// 2FA lock screens shared by the iPhone and Mac apps (contract 2026-12-02): the 2FA password prompt, the
/// "2FA locked" row that opens it, the settings page (turn on, turn off, change password, lock now, recovery code,
/// forgot) and the 2FA lock part of a shared collection's share screen (section 8).
enum TwoFactorLockText {
    static let unlock = String(localized: "twofa.lock.unlock", defaultValue: "Unlock")
    static let promptTitle = String(localized: "twofa.lock.prompt.title", defaultValue: "Unlock 2FA codes")
    static let promptText = String(localized: "twofa.lock.prompt.text", defaultValue: "Enter your 2FA password to show 2FA codes. They lock again after the time you chose in Settings.")
    /// The unlock prompt of a shared collection's share lock (contract 8).
    static func promptTitle(collection: String) -> String {
        String(localized: "twofa.lock.prompt.titleIn", defaultValue: "Unlock 2FA codes in \(collection)")
    }
    static let promptSharedText = String(localized: "twofa.lock.share.askOwner", defaultValue: "Ask the person who shared this collection for its 2FA password.")
    static let passwordLabel = String(localized: "twofa.lock.password", defaultValue: "2FA password")
    static let newPasswordLabel = String(localized: "twofa.lock.newPassword", defaultValue: "New 2FA password")
    static let confirmLabel = String(localized: "twofa.lock.confirm", defaultValue: "Repeat the 2FA password")
    static let currentPasswordLabel = String(localized: "twofa.lock.currentPassword", defaultValue: "Current 2FA password")
    static let pageTitle = String(localized: "twofa.lock.page.title", defaultValue: "2FA lock")
    static let rowTitle = String(localized: "twofa.lock.row", defaultValue: "Lock 2FA codes with a separate password")
    static let explain = String(localized: "twofa.lock.explain", defaultValue: "With the 2FA lock on, unlocking the vault shows your logins but not their 2FA codes. The codes need a second password, which is not your master password, and lock again after a while.")
    static let statusOn = String(localized: "twofa.lock.status.on", defaultValue: "On")
    static let statusOff = String(localized: "twofa.lock.status.off", defaultValue: "Off")
    static let statusUnlocked = String(localized: "twofa.lock.status.unlocked", defaultValue: "2FA codes are unlocked")
    static let statusLocked = String(localized: "twofa.lock.status.locked", defaultValue: "2FA codes are locked")
    static let locksIn = String(localized: "twofa.lock.locksIn", defaultValue: "Locks again in")
    /// Turn off kept dicts it could not open (contract 2 "Robust rewrites").
    static func keptLocked(_ count: Int) -> String {
        String(localized: "twofa.lock.keptLocked",
               defaultValue: "2FA lock is off, but \(count) 2FA secrets were locked with another 2FA password and stay locked.")
    }
    /// A member leaving a share (or forgetting a link) whose share key is locked (contract 8): the confirmation says
    /// first that those 2FA codes go from this copy. Shown only when > 0.
    static func leaveRemoves(_ count: Int) -> String {
        String(localized: "twofa.lock.leaveLocked",
               defaultValue: "\(count) 2FA codes here are locked. Leaving removes them from your copy. Unlock them first to keep them.")
    }
    /// Shared records no share lock governs (contract 8 `shared_plain`); shown only when > 0.
    static func sharedPlain(_ count: Int) -> String {
        String(localized: "twofa.lock.sharedPlain.v2",
               defaultValue: "\(count) logins in shared collections have no 2FA lock. Lock them from the collection's share settings.")
    }
    static let mixed = String(localized: "twofa.lock.mixed", defaultValue: "Some 2FA secrets are not locked yet, or were locked on another device with another 2FA password.")
    static let keepUnlocked = String(localized: "twofa.lock.keepUnlocked", defaultValue: "Keep 2FA codes unlocked for")
    static let turnOn = String(localized: "twofa.lock.turnOn", defaultValue: "Turn on 2FA lock")
    static let turnOff = String(localized: "twofa.lock.turnOff", defaultValue: "Turn off 2FA lock")
    static let turnOffText = String(localized: "twofa.lock.turnOff.text", defaultValue: "Your 2FA secrets are stored without the second password again.")
    static let change = String(localized: "twofa.lock.change", defaultValue: "Change 2FA password")
    static let lockNow = String(localized: "twofa.lock.lockNow", defaultValue: "Lock 2FA now")
    static let lock = String(localized: "Lock")
    static let forgot = String(localized: "twofa.lock.forgot", defaultValue: "Forgot 2FA password?")
    static let recoveryCodeLabel = String(localized: "twofa.lock.recovery.label", defaultValue: "Recovery code")
    static let recoveryHint = String(localized: "twofa.lock.recovery.hint", defaultValue: "25 letters and digits, for example ABCDE-FGHJK-\u{2026}")
    static let recover = String(localized: "twofa.lock.recovery.use", defaultValue: "Use recovery code")
    static let recovered = String(localized: "twofa.lock.recovered", defaultValue: "New 2FA password set. Your 2FA codes are unlocked.")
    static let lastResort = String(localized: "twofa.lock.lastResort", defaultValue: "Lost the recovery code too? Remove the locked 2FA keys")
    static let lastResortText = String(localized: "twofa.lock.lastResort.text", defaultValue: "Without the recovery code, the 2FA password cannot be recovered. You can remove every locked 2FA key from the vault, then set up 2FA again on each website. Logins and passwords stay as they are. To confirm, type the word below.")
    static let forgetButton = String(localized: "twofa.lock.forget", defaultValue: "Remove 2FA secrets")
    static let forgetWord = String(localized: "twofa.lock.forget.word", defaultValue: "REMOVE")
    static let forgetPrompt = String(localized: "twofa.lock.forget.prompt", defaultValue: "Type REMOVE to confirm")
    static let done = String(localized: "twofa.lock.done", defaultValue: "Done")
    static let removeSealed = String(localized: "twofa.lock.removeSealed", defaultValue: "Remove 2FA")
    static let sealedEditorHint = String(localized: "twofa.lock.sealedHint", defaultValue: "The 2FA secret is locked and stays as it is. Type or scan a new one to replace it, or remove it.")
    static let turnedOn = String(localized: "twofa.lock.turnedOn", defaultValue: "2FA lock is on.")
    static let turnedOff = String(localized: "twofa.lock.turnedOff", defaultValue: "2FA lock is off.")
    static let changed = String(localized: "twofa.lock.changed", defaultValue: "2FA password changed.")
    static let forgotten = String(localized: "twofa.lock.forgotten", defaultValue: "The locked 2FA secrets were removed.")

    // Recovery code (contract 7).
    static let recoveryTitle = String(localized: "twofa.lock.recovery.title", defaultValue: "Save your recovery code")
    static let recoveryText = String(localized: "twofa.lock.recovery.text", defaultValue: "If you forget the 2FA password, this code lets you set a new one. Keep it somewhere safe outside LocalGateKeys. It is shown only now.")
    static let copy = String(localized: "twofa.lock.recovery.copy", defaultValue: "Copy code")
    static let copied = String(localized: "Copied")
    static let recoverySaved = String(localized: "twofa.lock.recovery.saved", defaultValue: "I saved my recovery code")
    static let createRecovery = String(localized: "twofa.lock.recovery.create", defaultValue: "Create a recovery code")
    static let createRecoveryText = String(localized: "twofa.lock.recovery.missing", defaultValue: "This 2FA lock has no recovery code yet.")
    static let newRecovery = String(localized: "twofa.lock.recovery.new", defaultValue: "New recovery code")
    static let newRecoveryText = String(localized: "twofa.lock.recovery.newText", defaultValue: "Your old recovery code stops working.")

    // Shared collections (contract 8).
    static let shareOwnerOff = String(localized: "twofa.lock.share.row", defaultValue: "Lock 2FA codes in this collection")
    static let shareOwnerOn = String(localized: "twofa.lock.share.on", defaultValue: "2FA codes in this collection are locked")
    static let shareMemberLocked = String(localized: "twofa.lock.share.lockedHere", defaultValue: "2FA codes here are locked")
    static let shareExplain = String(localized: "twofa.lock.share.body", defaultValue: "Codes in this collection need a separate 2FA password. Give it to the people you share with. They unlock the codes on their own devices.")
    static let shareUpdateFirst = String(localized: "twofa.lock.share.updateFirst", defaultValue: "Everyone you share with must update LocalGateKeys first. Older versions don't show these logins.")
    static let shareReuseWarn = String(localized: "twofa.lock.share.reuseWarn", defaultValue: "Don't reuse your own 2FA password: the people you share with will know this one.")
    static var shareEnableWarning: String { shareUpdateFirst + " " + shareReuseWarn }
    static let manage = String(localized: "Manage")

    static func label(seconds: Int64) -> String {
        switch seconds {
        case 30: String(localized: "twofa.lock.time.30s", defaultValue: "30 seconds")
        case 60: String(localized: "twofa.lock.time.1m", defaultValue: "1 minute")
        case 3600: String(localized: "twofa.lock.time.1h", defaultValue: "1 hour")
        case 0: String(localized: "twofa.lock.time.untilLock", defaultValue: "Until the vault locks")
        default: String(localized: "twofa.lock.time.5m", defaultValue: "5 minutes")
        }
    }
}

/// The 2FA password prompt (Unlock 2FA codes). `onDone(true)` after a successful unlock, `false` on Cancel.
/// `locks` gives the records to try: a lock's (`TwoFactorLock.unlockLocks`, every lock of the current key_id) or
/// the `lock` of the sealed dict on screen. `collectionName` names a shared collection's share lock (contract 8).
struct TwoFactorUnlockSheet: View {
    let locks: @MainActor () -> [TOTPLockRecord]
    let collectionName: @MainActor () -> String?
    var onDone: (Bool) -> Void

    init(locks: @escaping @MainActor () -> [TOTPLockRecord], collectionName: @escaping @MainActor () -> String? = { nil },
         onDone: @escaping (Bool) -> Void) {
        self.locks = locks; self.collectionName = collectionName; self.onDone = onDone
    }

    /// The editor's prompt: the lock a save or move needed (`TwoFactorLock.pendingUnlock`), else the personal one.
    init(store: any ItemStore, onDone: @escaping (Bool) -> Void) {
        self.init(locks: { TwoFactorLock.shared.pendingUnlock(store).locks },
                  collectionName: { TwoFactorLock.shared.pendingUnlock(store).collectionName }, onDone: onDone)
    }

    /// The prompt of one lock: the personal one, or a shared collection's share lock.
    init(store: any ItemStore, scope: TwoFactorScope, collectionName: String?, onDone: @escaping (Bool) -> Void) {
        self.init(locks: { TwoFactorLock.unlockLocks(TwoFactorLock.shared.status(store, scope: scope)) },
                  collectionName: { collectionName }, onDone: onDone)
    }

    /// The sealed `totp` of an item on screen (its collection is named when a share lock holds it).
    init(totp: [String: JSONValue]?, onDone: @escaping (Bool) -> Void) {
        let keyID: String? = {
            guard case .string(let s)? = totp?["sealed"] else { return nil }
            return TOTPLock.keyID(ofSealed: s)
        }()
        self.init(locks: { TOTPLock.lockOf(totp).map { [$0] } ?? [] },
                  collectionName: { TwoFactorLock.shared.promptCollectionName(forKeyID: keyID) }, onDone: onDone)
    }

    @State private var password = ""
    @State private var error: String?
    @State private var working = false
    @State private var name: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: name.map { TwoFactorLockText.promptTitle(collection: $0) } ?? TwoFactorLockText.promptTitle)
                .font(.headline)
            Text(verbatim: name == nil ? TwoFactorLockText.promptText : TwoFactorLockText.promptSharedText)
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SecureField(TwoFactorLockText.passwordLabel, text: $password)
                .onSubmit { submit() }
                .disabled(working)
            if let error { Text(verbatim: error).font(.footnote).foregroundStyle(.red) }
            HStack {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button(role: .cancel) { password = ""; onDone(false) } label: { Text("Cancel") }
                    .keyboardShortcut(.cancelAction)
                Button { submit() } label: { Text(verbatim: TwoFactorLockText.unlock) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty || working)
            }
        }
        .padding(20)
        .frame(minWidth: 320)
        .onAppear { name = collectionName() }
        #if os(iOS)
        .presentationDetents([.medium])
        #endif
    }

    private func submit() {
        guard !password.isEmpty, !working else { return }
        working = true; error = nil
        let typed = password
        Task {
            do {
                try await TwoFactorLock.shared.unlock(password: typed, locks: locks())
                password = ""; working = false
                onDone(true)
            } catch {
                working = false
                self.error = TwoFactorLockFailure.from(error).message
            }
        }
    }
}

/// "2FA locked" with an Unlock button (item detail, codes): never a code. `totp` is the item's sealed dict.
struct TwoFactorLockedRow: View {
    let totp: [String: JSONValue]?
    @State private var prompting = false

    var body: some View {
        HStack {
            Label { Text(verbatim: TwoFactorLock.lockedLabel) } icon: { Image(systemName: "lock.fill") }
                .foregroundStyle(.secondary)
            Spacer()
            Button { prompting = true } label: { Text(verbatim: TwoFactorLockText.unlock) }
                .buttonStyle(.borderless)
        }
        .sheet(isPresented: $prompting) { TwoFactorUnlockSheet(totp: totp) { _ in prompting = false } }
    }
}

/// A recovery code shown once (contract 7): Copy, and Done only after "I saved my recovery code".
struct TwoFactorRecoveryCodeSheet: View {
    let code: String
    var onDone: () -> Void

    init(code: String, onDone: @escaping () -> Void) {
        self.code = code; self.onDone = onDone
    }

    @State private var saved = false
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: TwoFactorLockText.recoveryTitle).font(.headline)
            Text(verbatim: TwoFactorLockText.recoveryText).font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            // Five groups separated by spaces, wrapping only between groups; Copy keeps the hyphen form.
            Text(verbatim: Self.display(code))
                .font(.system(.title3, design: .monospaced))
                .textSelection(.enabled)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 8)
            Button {
                #if os(macOS)
                MacClipboard.shared.copy(code)
                #else
                SecretClipboard.shared.copy(code)
                #endif
                copied = true
            } label: { Text(verbatim: copied ? TwoFactorLockText.copied : TwoFactorLockText.copy) }
            Toggle(isOn: $saved) { Text(verbatim: TwoFactorLockText.recoverySaved) }
            HStack {
                Spacer()
                Button { onDone() } label: { Text(verbatim: TwoFactorLockText.done) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!saved)
            }
        }
        .padding(20)
        .frame(minWidth: 340)
        .interactiveDismissDisabled(!saved)
    }

    /// "RSPQ3-XCQLY-CC2RZ-PMPM4-6W3EA" shown as "RSPQ3 XCQLY CC2RZ PMPM4 6W3EA" (a line breaks only at a space).
    nonisolated static func display(_ code: String) -> String {
        code.split(separator: "-", omittingEmptySubsequences: true).joined(separator: " ")
    }
}

/// A recovery code waiting to be shown (sheet item).
struct TwoFactorShownCode: Identifiable {
    let id = UUID()
    let code: String
}

/// Settings › Lock & security › 2FA lock (`scope` personal), or a shared collection's share lock (the owner, from
/// the share screen; contract 8).
struct TwoFactorLockSettingsView: View {
    let store: any ItemStore
    let scope: TwoFactorScope
    let collectionName: String?

    init(store: any ItemStore, scope: TwoFactorScope = .personal, collectionName: String? = nil) {
        self.store = store; self.scope = scope; self.collectionName = collectionName
    }

    @State private var status: TOTPLockStatus?
    @State private var newPassword = ""
    @State private var confirmation = ""
    @State private var currentPassword = ""
    @State private var offPassword = ""
    @State private var recoveryCode = ""
    @State private var recoverPassword = ""
    @State private var recoverConfirmation = ""
    @State private var forgetText = ""
    @State private var chosenSeconds: Int64 = TOTPLock.defaultUnlockSeconds
    @State private var working = false
    @State private var message: String?
    @State private var error: String?
    @State private var prompting = false
    @State private var shownCode: TwoFactorShownCode?

    private var model: TwoFactorLock { TwoFactorLock.shared }
    private var isShare: Bool { if case .share = scope { return true }; return false }
    private var keyID: String? { status?.lock?.keyID }

    var body: some View {
        Form {
            Section {
                Text(verbatim: isShare ? TwoFactorLockText.shareExplain : TwoFactorLockText.explain)
                    .font(.callout).foregroundStyle(.secondary)
                LabeledContent(TwoFactorLockText.pageTitle,
                               value: status?.enabled == true ? TwoFactorLockText.statusOn : TwoFactorLockText.statusOff)
                if status?.mixed == true {
                    Text(verbatim: TwoFactorLockText.mixed).font(.footnote).foregroundStyle(.orange)
                }
                if !isShare, let count = status?.sharedPlain, count > 0 {
                    Text(verbatim: TwoFactorLockText.sharedPlain(count)).font(.footnote).foregroundStyle(.secondary)
                }
                if let message { Text(verbatim: message).font(.footnote).foregroundStyle(.green) }
                if let error { Text(verbatim: error).font(.footnote).foregroundStyle(.red) }
            }
            if status?.enabled == true { onSections } else { offSection }
        }
        .disabled(working)
        .navigationTitle(TwoFactorLockText.pageTitle)
        .onAppear { reload() }
        .onChange(of: model.revision) { reload() }
        .sheet(isPresented: $prompting) {
            TwoFactorUnlockSheet(store: store, scope: scope, collectionName: collectionName) { _ in prompting = false }
        }
        .sheet(item: $shownCode) { shown in
            TwoFactorRecoveryCodeSheet(code: shown.code) { shownCode = nil }
        }
    }

    private var timePicker: some View {
        Picker(TwoFactorLockText.keepUnlocked, selection: $chosenSeconds) {
            ForEach(TOTPLock.unlockChoices, id: \.self) { Text(verbatim: TwoFactorLockText.label(seconds: $0)).tag($0) }
        }
    }

    @ViewBuilder private var offSection: some View {
        Section {
            SecureField(TwoFactorLockText.newPasswordLabel, text: $newPassword)
            SecureField(TwoFactorLockText.confirmLabel, text: $confirmation)
            timePicker
            Text(verbatim: isShare ? TwoFactorLockText.shareEnableWarning : TwoFactorLock.enableWarning)
                .font(.footnote).foregroundStyle(.orange)
            Button { runReporting {
                // left_plain: secrets that could not be sealed stay plain, which the mixed note says.
                let made = try await model.enable(password: newPassword, confirmation: confirmation,
                                                  unlockSeconds: chosenSeconds, store: store, scope: scope)
                shownCode = TwoFactorShownCode(code: made.recoveryCode)
                return made.leftPlain > 0 ? TwoFactorLockText.turnedOn + " " + TwoFactorLockText.mixed : TwoFactorLockText.turnedOn
            } } label: { Text(verbatim: isShare ? TwoFactorLockText.shareOwnerOff : TwoFactorLockText.turnOn) }
            .disabled(newPassword.isEmpty || confirmation.isEmpty)
        }
    }

    @ViewBuilder private var onSections: some View {
        Section {
            if model.isUnlocked(keyID: keyID) {
                LabeledContent(TwoFactorLockText.statusUnlocked) {
                    if let at = model.expiresAt(keyID: keyID) {
                        Text(at, style: .timer).monospacedDigit().accessibilityLabel(Text(verbatim: TwoFactorLockText.locksIn))
                    }
                }
                if isShare {
                    Button { model.lock(keyID: keyID) } label: { Text(verbatim: TwoFactorLockText.lock) }
                } else {
                    Button { model.lockNow() } label: { Text(verbatim: TwoFactorLockText.lockNow) }
                }
            } else {
                LabeledContent(TwoFactorLockText.statusLocked) {
                    Button { prompting = true } label: { Text(verbatim: TwoFactorLockText.unlock) }
                }
            }
            timePicker
                .onChange(of: chosenSeconds) { _, value in model.unlockSeconds = value }
        }
        Section(TwoFactorLockText.recoveryCodeLabel) {
            let hasRecovery = status?.lock?.hasRecovery == true
            Text(verbatim: hasRecovery ? TwoFactorLockText.newRecoveryText : TwoFactorLockText.createRecoveryText)
                .font(.footnote).foregroundStyle(hasRecovery ? Color.secondary : Color.orange)
            Button { runReporting {
                let code = try await model.newRecoveryCode(store: store, scope: scope)
                shownCode = TwoFactorShownCode(code: code)
                return ""
            } } label: { Text(verbatim: hasRecovery ? TwoFactorLockText.newRecovery : TwoFactorLockText.createRecovery) }
            .disabled(!model.isUnlocked(keyID: keyID))
        }
        Section(TwoFactorLockText.change) {
            SecureField(TwoFactorLockText.currentPasswordLabel, text: $currentPassword)
            SecureField(TwoFactorLockText.newPasswordLabel, text: $newPassword)
            SecureField(TwoFactorLockText.confirmLabel, text: $confirmation)
            Button { run(TwoFactorLockText.changed) {
                try await model.changePassword(old: currentPassword, new: newPassword, confirmation: confirmation,
                                               store: store, scope: scope)
            } } label: { Text(verbatim: TwoFactorLockText.change) }
            .disabled(currentPassword.isEmpty || newPassword.isEmpty || confirmation.isEmpty)
        }
        Section(TwoFactorLockText.turnOff) {
            Text(verbatim: TwoFactorLockText.turnOffText).font(.footnote).foregroundStyle(.secondary)
            SecureField(TwoFactorLockText.passwordLabel, text: $offPassword)
            Button(role: .destructive) { runReporting {
                let kept = try await model.disable(password: offPassword, store: store, scope: scope)
                return kept > 0 ? TwoFactorLockText.keptLocked(kept) : TwoFactorLockText.turnedOff
            } } label: { Text(verbatim: TwoFactorLockText.turnOff) }
            .disabled(offPassword.isEmpty)
        }
        Section(TwoFactorLockText.forgot) {
            if status?.lock?.hasRecovery == true {
                // Recover first (contract 7): the recovery code and a new 2FA password.
                Text(verbatim: TwoFactorLockText.recoveryHint).font(.footnote).foregroundStyle(.secondary)
                TextField(TwoFactorLockText.recoveryCodeLabel, text: $recoveryCode)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.characters)
                    #endif
                SecureField(TwoFactorLockText.newPasswordLabel, text: $recoverPassword)
                SecureField(TwoFactorLockText.confirmLabel, text: $recoverConfirmation)
                Button { run(TwoFactorLockText.recovered) {
                    try await model.recover(code: recoveryCode, new: recoverPassword, confirmation: recoverConfirmation,
                                            store: store, scope: scope)
                } } label: { Text(verbatim: TwoFactorLockText.recover) }
                .disabled(recoveryCode.isEmpty || recoverPassword.isEmpty || recoverConfirmation.isEmpty)
            } else {
                Text(verbatim: TwoFactorLockFailure.noRecovery.message).font(.footnote).foregroundStyle(.secondary)
            }
        }
        // The last resort, personal lock only (contract 8: a share lock has no "forget"; its owner turns it off or
        // recovers it): every secret sealed under the personal key goes.
        if scope == .personal {
            Section(TwoFactorLockText.lastResort) {
                Text(verbatim: TwoFactorLockText.lastResortText).font(.footnote).foregroundStyle(.secondary)
                TextField(TwoFactorLockText.forgetPrompt, text: $forgetText)
                    .autocorrectionDisabled()
                Button(role: .destructive) { run(TwoFactorLockText.forgotten) { try model.forget(store: store) } } label: {
                    Text(verbatim: TwoFactorLockText.forgetButton)
                }
                .disabled(forgetText.trimmingCharacters(in: .whitespaces) != TwoFactorLockText.forgetWord)
            }
        }
    }

    private func reload() {
        status = model.status(store, scope: scope)
        chosenSeconds = model.unlockSeconds
    }

    private func run(_ success: String, _ action: @escaping @MainActor () async throws -> Void) {
        runReporting { try await action(); return success }
    }

    /// `run` whose action returns the message to show (empty: none).
    private func runReporting(_ action: @escaping @MainActor () async throws -> String) {
        working = true; message = nil; error = nil
        Task {
            do {
                let text = try await action()
                message = text.isEmpty ? nil : text
                newPassword = ""; confirmation = ""; currentPassword = ""; offPassword = ""; forgetText = ""; recoveryCode = ""
                recoverPassword = ""; recoverConfirmation = ""
            } catch {
                self.error = TwoFactorLockFailure.from(error).message
            }
            working = false
            reload()
        }
    }
}

/// The 2FA lock part of a shared collection's share screen (contract 8). The owner turns the share lock on and
/// manages it (`TwoFactorLockSettingsView` for the collection); a member sees whether the collection's codes are
/// locked and unlocks or locks them. Nothing when the vault is not open or a member's collection has no lock.
struct TwoFactorShareLockRow: View {
    let collectionID: String
    let collectionName: String
    let isOwner: Bool

    init(collectionID: String, collectionName: String, isOwner: Bool) {
        self.collectionID = collectionID; self.collectionName = collectionName; self.isOwner = isOwner
    }

    @State private var status: TOTPLockStatus?
    @State private var managing = false
    @State private var prompting = false

    private var model: TwoFactorLock { TwoFactorLock.shared }
    private var scope: TwoFactorScope { .share(collectionID) }

    /// Whether the row has anything to show (the share screen leaves out its heading otherwise).
    static func isShown(isOwner: Bool, collectionID: String) -> Bool {
        guard let store = TwoFactorLock.shared.store else { return false }
        return isOwner || TwoFactorLock.shared.status(store, scope: .share(collectionID))?.enabled == true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let store = model.store {
                let on = status?.enabled == true
                let unlocked = model.isUnlocked(keyID: status?.lock?.keyID)
                if isOwner && on {
                    HStack {
                        Label {
                            Text(verbatim: TwoFactorLockText.shareOwnerOn)
                        } icon: { Image(systemName: unlocked ? "lock.open" : "lock.fill") }
                        Spacer()
                        Button { managing = true } label: { Text(verbatim: TwoFactorLockText.manage) }
                    }
                } else if isOwner {
                    Text(verbatim: TwoFactorLockText.shareExplain).font(.footnote).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button { managing = true } label: { Text(verbatim: TwoFactorLockText.shareOwnerOff) }
                } else if on {
                    HStack {
                        Label {
                            Text(verbatim: unlocked ? TwoFactorLockText.statusUnlocked : TwoFactorLockText.shareMemberLocked)
                        } icon: { Image(systemName: unlocked ? "lock.open" : "lock.fill") }
                        Spacer()
                        if unlocked {
                            Button { model.lock(keyID: status?.lock?.keyID) } label: { Text(verbatim: TwoFactorLockText.lock) }
                        } else {
                            Button { prompting = true } label: { Text(verbatim: TwoFactorLockText.unlock) }
                        }
                    }
                    Text(verbatim: TwoFactorLockText.promptSharedText).font(.footnote).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Color.clear.frame(height: 0)
                    .sheet(isPresented: $prompting) {
                        TwoFactorUnlockSheet(store: store, scope: scope, collectionName: collectionName) { _ in prompting = false }
                    }
                    .sheet(isPresented: $managing, onDismiss: reload) {
                        managePage(store)
                    }
            }
        }
        .buttonStyle(.borderless)
        .onAppear { reload() }
        .onChange(of: model.revision) { reload() }
    }

    @ViewBuilder private func managePage(_ store: any ItemStore) -> some View {
        #if os(macOS)
        VStack(spacing: 0) {
            TwoFactorLockSettingsView(store: store, scope: scope, collectionName: collectionName).formStyle(.grouped)
            HStack {
                Spacer()
                Button(TwoFactorLockText.done) { managing = false }.keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(minWidth: 460, minHeight: 520)
        #else
        NavigationStack {
            TwoFactorLockSettingsView(store: store, scope: scope, collectionName: collectionName)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(TwoFactorLockText.done) { managing = false }
                    }
                }
        }
        #endif
    }

    private func reload() {
        guard let store = model.store else { status = nil; return }
        status = model.status(store, scope: scope)
    }
}
