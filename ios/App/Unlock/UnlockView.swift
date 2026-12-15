import SwiftUI
import UIKit
import UniformTypeIdentifiers
import AppShared

struct UnlockView: View {
    let model: AppLockModel
    /// "Start fresh anyway": 0 none, 1 first confirmation, 2 second.
    @State private var freshStep = 0
    /// "Forgot master password?": the recovery form replaces the password field.
    @State private var recovering = false

    var body: some View {
        ZStack {
            AuroraBackground()
            // 2026-11-28 redesign (option B): the controls sit under the title instead of at the bottom, the biometric
            // unlock is the main button when it is on, and "Forgot master password?" stays at the bottom. Scrolls on
            // small screens and with the keyboard up (the recovery form is long).
            GeometryReader { geo in
                ScrollView {
                    VStack(spacing: 0) {
                        header
                        if model.needsPassword {
                            AppPasswordUnlockPanel(model: model, recovering: $recovering).padding(.top, 32)
                        } else {
                            Button {
                                Task { await model.unlock() }
                            } label: {
                                Label("Unlock", systemImage: Biometry.current.symbol)
                            }
                            .buttonStyle(UnlockButtonStyle(prominent: true))
                            .disabled(model.state == .unlocking)
                            .padding(.top, 32)
                        }
                        Spacer(minLength: 32)
                        if model.needsPassword && !recovering {
                            Button("Forgot master password?") { recovering = true }
                                .font(.subheadline).padding(.bottom, 24)
                        }
                    }
                    .padding(.horizontal, 24)
                    .frame(maxWidth: 440)
                    .frame(maxWidth: .infinity, minHeight: geo.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
                .scrollDismissesKeyboard(.interactively)
            }
        }
        // Alerts, so Cancel stays visible on iOS 26 (tester feedback 1, as Erase).
        .alert(AppLockModel.startFreshConfirm1, isPresented: step(1)) {
            Button("Start fresh", role: .destructive) { freshStep = 2 }
            Button("Cancel", role: .cancel) { freshStep = 0 }
        }
        .alert(AppLockModel.startFreshConfirm2, isPresented: step(2)) {
            Button("Start fresh now", role: .destructive) {
                freshStep = 0
                Task { await model.startFreshAnyway() }
            }
            Button("Cancel", role: .cancel) { freshStep = 0 }
        }
        // Once, after this iPhone erased itself because another device removed it from sync.
        .alert(DeviceRemoval.erasedTitle, isPresented: Binding(get: { model.showsRemovalNotice && freshStep == 0 },
                                                               set: { if !$0 { model.dismissRemovalNotice() } })) {
            Button("OK") { model.dismissRemovalNotice() }
        } message: { Text(DeviceRemoval.erasedMessage) }
    }

    private var header: some View {
        VStack(spacing: 0) {
            Image("BrandMark")
                .resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                .frame(width: 84, height: 84)
                .shadow(color: .black.opacity(0.25), radius: 16, y: 6)
                .accessibilityHidden(true)
            Text("LocalGateKeys").font(.title.bold()).foregroundStyle(Palette.text).padding(.top, 16)
            if model.needsPassword && !recovering {
                Text("Welcome back").font(.subheadline).foregroundStyle(Palette.secondaryText).padding(.top, 4)
            }
            if let message = model.errorMessage {
                Text(message).font(.callout).foregroundStyle(Palette.secondaryText)
                    .multilineTextAlignment(.center).padding(.top, 16)
            }
            if model.offersStartFresh {
                Button("Start fresh anyway", role: .destructive) { freshStep = 1 }
                    .disabled(model.state == .unlocking).padding(.top, 12)
            }
        }
        .padding(.top, 56)
    }

    private func step(_ n: Int) -> Binding<Bool> {
        Binding(get: { freshStep == n }, set: { if !$0, freshStep == n { freshStep = 0 } })
    }
}

/// Task 7: the password field, the biometric shortcut and "Forgot master password?" (24 words + a new password).
/// The typed text lives only in this view's state and is cleared after each try.
struct AppPasswordUnlockPanel: View {
    let model: AppLockModel
    @Binding var recovering: Bool
    @State private var password = ""
    /// The eye button: shows the typed password; hidden again after each try.
    @State private var revealed = false
    private enum PasswordFocus { case hidden, shown }
    @FocusState private var focus: PasswordFocus?
    @State private var phrase = ""
    @State private var newPassword = ""
    @State private var confirm = ""
    @State private var problem: String?
    @State private var pickingKeyFile = false

    var body: some View {
        VStack(spacing: 14) {
            if !recovering {
                if model.biometricShortcut {
                    Button { Task { await model.unlock() } } label: {
                        Label(String(localized: "Unlock with \(Biometry.current.name)"), systemImage: Biometry.current.symbol)
                    }
                    .buttonStyle(UnlockButtonStyle(prominent: true))
                    .disabled(model.state == .unlocking)
                    HStack(spacing: 12) {
                        Rectangle().fill(Palette.glassBorder).frame(height: 1)
                        Text("or").font(.footnote).foregroundStyle(Palette.secondaryText)
                        Rectangle().fill(Palette.glassBorder).frame(height: 1)
                    }
                    .padding(.vertical, 4)
                    .accessibilityHidden(true)
                }
                passwordField
                factorRows
                Button(action: submit) { Text("Unlock") }
                    .buttonStyle(UnlockButtonStyle(prominent: !model.biometricShortcut))
                    .disabled(model.state == .unlocking || password.isEmpty)
            } else {
                Text("Type your 24-word recovery phrase, then choose a new master password.")
                    .font(.callout).foregroundStyle(Palette.secondaryText)
                TextField("Recovery phrase", text: $phrase,
                          prompt: Text("24 words, in order").foregroundStyle(Palette.secondaryText), axis: .vertical)
                    .lineLimit(3...6).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .modifier(GlassField())
                // UX audit 2026-11-18 #30: a live word count, and the words that are not in the list (a typo, not
                // the wrong phrase).
                if !phrase.isEmpty {
                    Text(PhraseProgress.countText(phrase)).font(.footnote).foregroundStyle(Palette.secondaryText)
                        .accessibilityIdentifier("recovery-phrase-count")
                    let unknown = PhraseProgress.unknownWords(phrase)
                    if !unknown.isEmpty {
                        Text(PhraseProgress.unknownText(unknown)).font(.footnote).foregroundStyle(Palette.warning)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                SecureField("New master password", text: $newPassword).textContentType(.newPassword).modifier(GlassField())
                SecureField("Confirm new master password", text: $confirm).textContentType(.newPassword).modifier(GlassField())
                if let problem { Text(problem).font(.callout).foregroundStyle(Palette.danger) }
                Button {
                    if let p = AppPasswordRules.problem(newPassword, confirm: confirm) { problem = p; return }
                    let (ph, pw) = (phrase, newPassword)
                    phrase = ""; newPassword = ""; confirm = ""; problem = nil
                    Task { await model.recover(phrase: ph, newPassword: pw) }
                } label: {
                    Text("Unlock and set password")
                }
                .buttonStyle(UnlockButtonStyle(prominent: true))
                .disabled(model.state == .unlocking || phrase.isEmpty || newPassword.isEmpty)
                Button("Back") { recovering = false; problem = nil }
            }
        }
        .sheet(isPresented: $pickingKeyFile) {
            KeyFilePicker { url in model.chooseKeyFile(url) }.ignoresSafeArea()
        }
    }

    /// A tall field with a show/hide eye (2026-11-28 redesign). The secure field keeps the "Master password" label for
    /// VoiceOver and the UI tests.
    private var passwordField: some View {
        HStack(spacing: 4) {
            // Both fields stay in place and the eye moves the focus between them: swapping one view for the other
            // dropped the keyboard.
            ZStack {
                let prompt = Text("Master password").foregroundStyle(Palette.secondaryText)
                SecureField("Master password", text: $password, prompt: prompt)
                    .focused($focus, equals: .hidden)
                    .opacity(revealed ? 0 : 1).allowsHitTesting(!revealed).accessibilityHidden(revealed)
                TextField("Master password", text: $password, prompt: prompt)
                    .focused($focus, equals: .shown)
                    .opacity(revealed ? 1 : 0).allowsHitTesting(revealed).accessibilityHidden(!revealed)
            }
            .textContentType(.password).textInputAutocapitalization(.never).autocorrectionDisabled()
            .font(.body).foregroundStyle(Palette.text)
            .submitLabel(.go).onSubmit(submit)
            Button {
                let typing = focus != nil
                revealed.toggle()
                if typing { focus = revealed ? .shown : .hidden }
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .foregroundStyle(Palette.secondaryText)
                    .frame(width: 44, height: 44)
            }
            .accessibilityLabel(revealed ? Text("Hide") : Text("Show"))
        }
        .padding(.leading, 16).padding(.trailing, 6)
        .frame(minHeight: 58)
        .background(Palette.glassFill, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(Palette.glassBorder, lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 16))
        .onTapGesture { focus = revealed ? .shown : .hidden }
    }

    /// Task 8: what else the app password needs. The key file (picked now, else the remembered one) and "Don't
    /// remember"; the YubiKey is read when Unlock is tapped (the NFC sheet asks for the tap).
    @ViewBuilder private var factorRows: some View {
        if model.keyFileSpec != nil {
            let name = model.pickedKeyFile?.lastPathComponent ?? model.rememberedKeyFile?.name
            HStack {
                Text(name.map(PhoneFactors.keyFileChosen) ?? PhoneFactors.noKeyFileChosen)
                    .font(.callout).foregroundStyle(Palette.secondaryText).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button(PhoneFactors.chooseKeyFileButton) { pickingKeyFile = true }
                    .disabled(model.state == .unlocking)
            }
            // Only while Settings › "Remember the key file location" is on (Android shows its switch only then).
            if AppSettings.shared.rememberKeyFile {
                Toggle(PhoneFactors.dontRemember, isOn: Binding(get: { model.dontRememberKeyFile },
                                                                set: { model.dontRememberKeyFile = $0 }))
                    .font(.callout)
            }
        }
        if let spec = model.yubiKeySpec {
            Text(PhoneFactors.yubiKeyNeeded(slot: spec.slot ?? PhoneFactors.defaultSlot))
                .font(.callout).foregroundStyle(Palette.secondaryText).multilineTextAlignment(.center)
        }
    }

    private func submit() {
        guard !password.isEmpty, model.state != .unlocking else { return }
        let pw = password
        password = ""
        revealed = false
        Task { await model.unlock(password: pw) }
    }
}

/// The lock screen's two button looks (2026-11-28 redesign): a filled capsule for the main action, a glass outline for
/// the other one.
struct UnlockButtonStyle: ButtonStyle {
    let prominent: Bool
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline).multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .frame(maxWidth: .infinity, minHeight: 54)
            .foregroundStyle(prominent ? Palette.onAccent : Palette.accentText)
            .background {
                if prominent {
                    Capsule().fill(Palette.accent)
                } else {
                    Capsule().fill(Palette.glassFill).overlay(Capsule().strokeBorder(Palette.glassBorder, lineWidth: 1))
                }
            }
            .contentShape(Capsule())
            .opacity(isEnabled ? (configuration.isPressed ? 0.75 : 1) : 0.5)
    }
}

/// The recovery form's fields, in the same glass look as the master password field.
struct GlassField: ViewModifier {
    func body(content: Content) -> some View {
        content
            .font(.body).foregroundStyle(Palette.text)
            .padding(.horizontal, 16).padding(.vertical, 14)
            .frame(minHeight: 54)
            .background(Palette.glassFill, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(Palette.glassBorder, lineWidth: 1))
    }
}

/// The key-file picker: `UIDocumentPickerViewController` opening the file in place (`asCopy: false`), so the file is
/// never copied into the app; the URL's security scope is used to read it and, after a successful unlock or change,
/// to bookmark it.
struct KeyFilePicker: UIViewControllerRepresentable {
    let onPick: @MainActor (URL) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    @MainActor final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: @MainActor (URL) -> Void
        init(onPick: @escaping @MainActor (URL) -> Void) { self.onPick = onPick }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { onPick(url) }
        }
    }
}

/// The recovery form's live check (audit 2026-11-18 #30): how many words are typed, and which typed words are not in
/// the BIP39 English list. Only a hint: `BIP39.entropy(from:)` still decides.
enum PhraseProgress {
    private static let known: Set<String> = Set((try? BIP39.words()) ?? [])

    /// 2026-11-28: people write the words with commas, one per line, or numbered as the setup screen shows them
    /// ("1. abandon, 2. ability"). Every word in the list is plain a-z, so anything that is not a letter separates
    /// words: commas, full stops, numbers, dashes and line breaks all become spaces. Used for the live count and
    /// before the phrase is checked (`AppLockModel.recover`).
    static func cleaned(_ text: String) -> String {
        String(text.map { $0.isLetter ? $0 : " " })
    }

    /// Split on whitespace after the same compatibility mapping and lowercasing the phrase check uses.
    static func words(_ text: String) -> [String] {
        cleaned(text).decomposedStringWithCompatibilityMapping.lowercased()
            .split(whereSeparator: { $0.isWhitespace }).map(String.init)
    }

    /// The finished words not in the list; the word still being typed (nothing after it yet) is never flagged.
    static func unknownWords(_ text: String) -> [String] {
        guard !known.isEmpty else { return [] }
        var list = words(text)
        if let last = text.last, last.isLetter, !list.isEmpty { list.removeLast() }
        return list.filter { !known.contains($0) }
    }

    static func countText(_ text: String) -> String {
        let count = words(text).count
        return String(localized: "unlock.phraseCount", defaultValue: "\(count) of 24 words")
    }

    static func unknownText(_ unknown: [String]) -> String {
        let list = unknown.joined(separator: ", ")
        return String(localized: "unlock.phraseUnknown", defaultValue: "Not in the word list: \(list). Check the spelling.")
    }
}
