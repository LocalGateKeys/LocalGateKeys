import SwiftUI
import LocalAuthentication
import AppShared

/// Task 7: the app-password rules and words, shared with Android (`AppPasswordText`).
enum AppPasswordRules {
    static let minLength = 12
    static let minScore = 3
    static var labels: [String] {
        [String(localized: "Very weak"), String(localized: "Weak"), String(localized: "Fair"), String(localized: "Strong"),
         String(localized: "Very strong")]
    }
    /// Settings without a master password yet (UX 2026-11: only until the one-time screen has set it).
    static var footerOff: String {
        DeviceText.isPad ? String(localized: "ipad.appPasswordSettings.masterNotSet", defaultValue: "No master password is set yet, so anyone who knows this iPad's passcode can open LocalGateKeys. Set one to close that.") : String(localized: "appPasswordSettings.masterNotSet", defaultValue: "No master password is set yet, so anyone who knows this iPhone's passcode can open LocalGateKeys. Set one to close that.")
    }
    static var footerOn: String {
        let name = Biometry.current.name
        return DeviceText.isPad ? String(localized: "ipad.appPasswordSettings.masterOpensOnlyWith", defaultValue: "LocalGateKeys opens only with this iPad's master password, your recovery phrase, or (if on) \(name). The iPad passcode cannot open it. This password is separate from your PC's master password.") : String(localized: "appPasswordSettings.masterOpensOnlyWith", defaultValue: "LocalGateKeys opens only with this iPhone's master password, your recovery phrase, or (if on) \(name). The iPhone passcode cannot open it. This password is separate from your PC's master password.")
    }
    static var phraseWarning: String {
        String(localized: "Write these 24 words down and keep them somewhere safe. They are the only way back in if you forget the master password. No password and no phrase means no way in: nobody, including us, can open the vault for you.")
    }
    /// The one-time "Create your master password" screen: why it is asked for (new installs and updates alike).
    static var whyText: String {
        DeviceText.isPad ? String(localized: "ipad.appPasswordSettings.masterWhy", defaultValue: "Choose a master password for your vault. From now on it opens LocalGateKeys on this iPad, so knowing the iPad's passcode is no longer enough. It is separate from your PC's master password.") : String(localized: "appPasswordSettings.masterWhy", defaultValue: "Choose a master password for your vault. From now on it opens LocalGateKeys on this iPhone, so knowing the iPhone's passcode is no longer enough. It is separate from your PC's master password.")
    }
    /// The last setup step on a device with biometrics: the shortcut is turned on with the password (owner, UX 2026-11).
    static var biometricOnText: String {
        String(localized: "\(Biometry.current.name) unlock is turned on too, so you don't have to type the password every time. You can turn it off in Settings.")
    }

    /// The desktop sync/backup password rule (12+ characters, `estimate_strength` score 3+, both entries equal).
    static func problem(_ password: String, confirm: String) -> String? {
        if password.unicodeScalars.count < minLength { return String(localized: "Use at least \(minLength) characters.") }
        if PasswordStrength.estimate(password).score < minScore { return String(localized: "Too easy to guess. Add more words or characters.") }
        if password != confirm { return String(localized: "The two passwords do not match.") }
        return nil
    }

    static func label(_ password: String) -> String { labels[min(max(PasswordStrength.estimate(password).score, 0), 4)] }

    /// Three distinct word positions (0-based, ascending), without modulo bias.
    static func confirmPositions(random: any RandomSource) -> [Int] {
        var picked = Set<Int>()
        while picked.count < 3 {
            let b = Int(random.bytes(count: 1)[0])
            if b < 240 { picked.insert(b % BIP39.wordCount) }
        }
        return picked.sorted()
    }

    static func confirms(phrase: String, positions: [Int], typed: [String]) -> Bool {
        let words = phrase.split(separator: " ").map(String.init)
        guard positions.count == typed.count else { return false }
        return zip(positions, typed).allSatisfy { words[$0] == $1.trimmingCharacters(in: .whitespaces).lowercased() }
    }
}

/// Turns the app password on and off, changes it and sets the Face ID shortcut, while the vault is unlocked.
/// `keychain` is the unlocked app's (`AppLockModel.keychain`): it reads the local key and re-protects the sync slots.
@MainActor
struct AppPasswordController {
    let store: AppPasswordStore
    let keychain: any KeychainVault
    var journal: any AppPasswordReprotectJournal = KeychainReprotectJournal()
    /// Task 8: the key-file bookmark and the YubiKey over NFC (nil: no factors can be supplied or added).
    var factors: (any PhoneFactorSourcing)? = nil
    var settings: AppSettings = .shared
    /// Sub-plan 08: the open vault is the duress password's second vault (`AppLockModel.secondSession`).
    var secondSession = false
    var duress: PhoneDuress? = PhoneDuress.shared()

    /// In a duress session the real app password's record is never touched: turning it off, the Face ID shortcut
    /// and the key file / YubiKey end with "not available right now" (Android parity).
    private func refuseInSecondSession() throws {
        if secondSession { throw DuressError("unavailable") }
    }

    private func localKey() throws -> [UInt8] {
        guard let k = try keychain.read(.localKey) else { throw LocalStoreError.noLocalKey }
        return k
    }

    func prepare(password: String) async throws -> (file: MasterKeyFile, phrase: String) {
        let key = try localKey()
        let store = self.store
        return try await Task.detached(priority: .userInitiated) {
            try store.prepare(localKey: key, password: password, random: SystemRandomSource())
        }.value
    }

    /// After the phrase was confirmed (UX 2026-11, the master password every install gets). Nothing about the
    /// passcode unlock changes until the new file was written beside the live one, read back from disk and opened
    /// with `password` and with `phrase` to this vault's local key (`AppPasswordStore.writeVerified`); only then does
    /// it move into place (password mode from here on). Then the biometric shortcut when `biometric` (on by default
    /// when the device has biometrics enrolled; storing the item needs no prompt, and a failure only leaves it off),
    /// the sync slots without `.userPresence`, and last the passcode item of the local key is deleted. Never over a
    /// file that is already there (that would replace the phrase the person wrote down). An error or a kill before the
    /// move leaves the passcode unlock as it was; after it, the next unlock finishes the rest (`SystemUnlocker`:
    /// `repairAtUnlock` and the passcode item delete).
    func commit(_ file: MasterKeyFile, password: String, phrase: String, biometric: Bool) async throws {
        guard !store.isOn else { throw AppPasswordError.alreadyOn }
        let key = try localKey()
        let store = self.store, journal = self.journal
        try await Task.detached(priority: .userInitiated) {
            try Self.goLive(store: store, file: file, localKey: key, password: password, phrase: phrase, journal: journal)
        }.value
        if biometric { try? store.biometric.store(key) }
        try AppPasswordKeychainMigration.reprotect(keychain, journal: journal)
        try SystemKeychainVault().delete(.localKey)
    }

    /// `commit`'s first step, off the main actor: the checked file goes live (`writeVerified`, the journal's mark
    /// first), then the words are kept so Settings can show them again (owner 2026-11-27). A failure to keep them is
    /// ignored: Settings then offers new words.
    nonisolated static func goLive(store: AppPasswordStore, file: MasterKeyFile, localKey: [UInt8], password: String,
                                   phrase: String, journal: any AppPasswordReprotectJournal) throws {
        try store.writeVerified(file, localKey: localKey, password: password, phrase: phrase) {
            try AppPasswordKeychainMigration.begin(journal: journal)
        }
        try? store.writeWords(localKey: localKey, phrase: phrase, random: SystemRandomSource())
    }

    /// A new password (Task 8: the factors stay; a YubiKey answers a new challenge, one more tap). Verify before
    /// commit: the new file must open again before it replaces the old one (`AppPasswordStore.rewrap`).
    /// `keyFile`: the key file picked for this change (nil: the remembered one).
    /// Sub-plan 08 (Ruling T5a-b): in a duress session only the second vault's password changes, throttled like
    /// this one; the real change refuses the duress password and anything one edit from it.
    func change(current: String, new: String, keyFile: URL? = nil) async throws {
        let routing = DuressRouting(inDuressSession: { secondSession }, duress: duress, throttle: store)
        try await routing.changePassword(localKey: { try localKey() }, current: current, new: new) {
            let input = try await factorInput(keyFile: keyFile)
            let store = self.store, duress = self.duress
            try await Task.detached(priority: .userInitiated) {
                var opened = try await store.openKeepingFactors(password: current, factors: input)
                defer { opened.clear() }
                try duress?.checkNewPassword(realKey: opened.key, newPassword: new, decoySession: false)
                try await store.rewrap(opened, password: new, random: SystemRandomSource())
                // New words with every new password, so words someone read before the change stop working
                // (owner 2026-11-27). Only in the real session: this closure never runs in a duress session.
                _ = try store.renewWords(localKey: opened.key, random: SystemRandomSource())
            }.value
            rememberPicked(keyFile)
        }
    }

    /// Settings › Recovery words: the current password (and its key file / YubiKey) must open the file to the open
    /// vault's local key, a counted try; then the kept words, or nil when none are kept (Settings then offers
    /// `newWords`). Refused in a duress session, as the Face ID shortcut is.
    func words(current: String, keyFile: URL? = nil) async throws -> String? {
        try refuseInSecondSession()
        let input = try await factorInput(keyFile: keyFile)
        var key = try localKey()
        defer { for i in key.indices { key[i] = 0 } }
        // The task gets its own buffer in a box (as `verify`), zeroed here once it ends.
        let store = self.store, session = KeyBytes(Array(key))
        defer { session.zero() }
        let phrase = try await Task.detached(priority: .userInitiated) { () async throws -> String? in
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            guard Envelope.same(opened.key, session.bytes) else { throw AppPasswordError.wrongPassword }
            return store.readWords(localKey: opened.key)
        }.value
        rememberPicked(keyFile)
        return phrase
    }

    /// After the current password (as `words`): a new 24-word phrase replaces the old one, which stops working. The
    /// password wrapper stays. Returns the new phrase.
    func newWords(current: String, keyFile: URL? = nil) async throws -> String {
        try refuseInSecondSession()
        let input = try await factorInput(keyFile: keyFile)
        var key = try localKey()
        defer { for i in key.indices { key[i] = 0 } }
        // The task gets its own buffer in a box (as `verify`), zeroed here once it ends.
        let store = self.store, session = KeyBytes(Array(key))
        defer { session.zero() }
        let phrase = try await Task.detached(priority: .userInitiated) { () async throws -> String in
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            guard Envelope.same(opened.key, session.bytes) else { throw AppPasswordError.wrongPassword }
            return try store.renewWords(localKey: opened.key, random: SystemRandomSource())
        }.value
        rememberPicked(keyFile)
        return phrase
    }

    /// The current password (and its factors), then the local key goes back into the Keychain with `.userPresence`,
    /// the shortcut and the file are removed, and the sync slots get `.userPresence` again. The key file is
    /// forgotten: without the app password there are no factors.
    func turnOff(current: String, keyFile: URL? = nil) async throws {
        try refuseInSecondSession()
        let input = try await factorInput(keyFile: keyFile)
        let store = self.store
        let key = try await Task.detached(priority: .userInitiated) {
            try await store.open(password: current, factors: input)
        }.value
        factors?.forgetKeyFile()
        // The duress password is a second app password: it goes with the app password (sub-plan 08).
        duress?.eraseAll()
        try AppPasswordKeychainMigration.begin(journal: journal)
        try SystemKeychainVault().addPasscodeProtected(.localKey, key)
        store.removeAll()
        // A crash before this finishes: the next (passcode) unlock re-runs it (`repairAtUnlock`).
        try AppPasswordKeychainMigration.reprotect(keychain, journal: journal)
    }

    /// The owner check with the app password on (`AppPasswordGate`, audit 2026-11-10): `current` (with today's key
    /// file and YubiKey) must open to the open vault's local key, through the unlock's wrong-try delay and count. In a
    /// duress session it is checked against the second vault only, as for the duress setup (no oracle on the real one).
    func verify(current: String) async throws {
        var session = try localKey()
        defer { for i in session.indices { session[i] = 0 } }
        // The task gets its own buffer in a box (not a copy-on-write share of `session`), zeroed here once it ends.
        let store = self.store, key = KeyBytes(Array(session))
        defer { key.zero() }
        if secondSession {
            guard let duress else { throw AppPasswordError.wrongPassword }
            try await Task.detached(priority: .userInitiated) {
                let wait = store.waitSeconds()
                if wait > 0 { throw AppPasswordError.wait(seconds: wait) }
                var opened = duress.tryOpen(password: current) ?? []
                defer { for i in opened.indices { opened[i] = 0 } }
                guard !opened.isEmpty, Envelope.same(opened, key.bytes) else { store.noteWrongTry(); throw AppPasswordError.wrongPassword }
                store.clearFailures()
            }.value
            return
        }
        let input = try await factorInput(keyFile: nil)
        try await Task.detached(priority: .userInitiated) {
            var opened = try await store.open(password: current, factors: input)
            defer { for i in opened.indices { opened[i] = 0 } }
            guard Envelope.same(opened, key.bytes) else { throw AppPasswordError.wrongPassword }
        }.value
    }

    func setFaceID(_ on: Bool) throws {
        try refuseInSecondSession()
        if on, settings.factorsAlwaysAsk, store.hasFactors { throw FactorMessageError(PhoneFactors.faceIDOff) }
        if on { try store.biometric.store(try localKey()) } else { try store.biometric.remove() }
    }

    // MARK: Task 8: key file and YubiKey (Settings › App password, only while it is on)

    var specs: [FactorSpec] { store.factorSpecs }
    var keyFileSpec: FactorSpec? { specs.first { $0.kind == .keyFile } }

    /// True when today's key file must be picked first (it is set and this iPhone does not remember it).
    var needsKeyFilePick: Bool {
        guard let spec = keyFileSpec else { return false }
        return factors?.rememberedKeyFile(check: spec.check) == nil
    }

    /// Today's factors: the picked (else remembered) key file's bytes and the NFC responder.
    private func factorInput(keyFile picked: URL?) async throws -> FactorSecrets {
        var input = FactorSecrets()
        guard let factors else { return input }
        let specs = self.specs
        if let spec = specs.first(where: { $0.kind == .keyFile }),
           let url = picked ?? factors.rememberedKeyFile(check: spec.check)?.url {
            input.keyFile = try await factors.readKeyFile(url)
        }
        if let spec = specs.first(where: { $0.kind == .yubiKeyHMAC }) {
            input.yubiKey = factors.yubiKey(slot: spec.slot ?? PhoneFactors.defaultSlot, confirming: false)
        }
        return input
    }

    /// A key file picked for a change is remembered once the change succeeded.
    private func rememberPicked(_ url: URL?) {
        guard settings.rememberKeyFile, let url, let spec = keyFileSpec else { return }
        factors?.rememberKeyFile(url, check: spec.check)
    }

    /// Adds the key file `file` (opened in place by the picker; read within `KeyFile.maxBytes`, never copied), or
    /// replaces the one that is set (as Android: `rewrap` drops the old key file for the added one). The password and
    /// today's factors (the current key file included) open the file first; a YubiKey that stays answers a new
    /// challenge. `remember`: the setting "Remember the key file location"; off forgets any bookmark.
    func addKeyFile(current: String, file: URL, remember: Bool, keyFile: URL? = nil) async throws {
        try refuseInSecondSession()
        guard let factors else { throw FactorError.required([.keyFile]) }
        let input = try await factorInput(keyFile: keyFile)
        let data = try await factors.readKeyFile(file)
        let store = self.store
        let check = try await Task.detached(priority: .userInitiated) { () async throws -> String in
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            var enrolled = try CompositeKey.enrolKeyFile(data)
            defer { for i in enrolled.secret.indices { enrolled.secret[i] = 0 } }
            try await store.rewrap(opened, password: current, added: ([enrolled.spec], [enrolled.secret]), random: SystemRandomSource())
            return enrolled.spec.check
        }.value
        if remember { factors.rememberKeyFile(file, check: check) } else { factors.forgetKeyFile() }
    }

    /// Adds the YubiKey answering from `slot` (two taps that must agree, then the wrapper is rewritten).
    func addYubiKey(current: String, slot: Int = PhoneFactors.defaultSlot, keyFile: URL? = nil) async throws {
        try refuseInSecondSession()
        guard !specs.contains(where: { $0.kind == .yubiKeyHMAC }) else { throw PhoneFactors.alreadySet }
        guard let factors else { throw FactorError.required([.yubiKeyHMAC]) }
        let input = try await factorInput(keyFile: keyFile)
        let respond = factors.yubiKey(slot: slot, confirming: true)
        let store = self.store
        try await Task.detached(priority: .userInitiated) {
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            var enrolled = try await CompositeKey.enrolYubiKey(slot: slot, random: SystemRandomSource(), respond: respond)
            defer { for i in enrolled.secret.indices { enrolled.secret[i] = 0 } }
            try await store.rewrap(opened, password: current, added: ([enrolled.spec], [enrolled.secret]), random: SystemRandomSource())
        }.value
        rememberPicked(keyFile)
    }

    /// Removes the key file or the YubiKey; with none left the file is version 1 again.
    func removeFactor(_ kind: FactorKind, current: String, keyFile: URL? = nil) async throws {
        try refuseInSecondSession()
        guard specs.contains(where: { $0.kind == kind }) else { throw PhoneFactors.notSet }
        let input = try await factorInput(keyFile: keyFile)
        let store = self.store
        try await Task.detached(priority: .userInitiated) {
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            try await store.rewrap(opened, password: current, dropping: kind, random: SystemRandomSource())
        }.value
        if kind == .keyFile { factors?.forgetKeyFile() } else { rememberPicked(keyFile) }
    }

    /// "Remember the key file location on this phone" (Android `setRemember`, on by default): off forgets the
    /// remembered key file and none is remembered (unlock and Settings ask for it each time); on remembers the next
    /// one picked.
    func setRememberKeyFile(_ on: Bool) {
        settings.rememberKeyFile = on
        if !on { factors?.forgetKeyFile() }
    }

    /// "Always ask for the key file / YubiKey": on deletes the Face ID shortcut item (less access, no password
    /// needed); the unlock enforces it too (`SystemUnlocker`).
    func setAlwaysAsk(_ on: Bool) throws {
        try refuseInSecondSession()
        if on, !store.hasFactors { throw FactorMessageError(PhoneFactors.alwaysAskNeedsFactor) }
        settings.factorsAlwaysAsk = on
        if on { try store.biometric.remove() }
    }

    // MARK: sub-plan 08: the duress password (Settings › App password › Duress password)

    /// What Settings shows: inside a duress session it looks not set up.
    func duressStatus() -> (on: Bool, hours: Int) {
        guard !secondSession, let duress, duress.configured, var key = try? localKey() else { return (false, PhoneDuress.defaultHours) }
        defer { for i in key.indices { key[i] = 0 } }
        return (true, duress.realHours(realKey: key) ?? PhoneDuress.defaultHours)
    }

    /// Sets up the duress password. The current app password is checked first (in a duress session against the
    /// second vault, counted like any wrong try, never against the real one); there every check runs and then the
    /// plain "couldn't save" ends it with nothing written. `real` is the open (real) vault's snapshot the sample
    /// items take the user name from.
    func setUpDuress(current: String, password: String, confirm: String, hours: Int, isPro: Bool,
                     real: StoreSnapshot) async throws {
        guard isPro else { throw DuressError("pro") }
        guard store.isOn else { throw DuressError("needs_password") }
        guard password.utf8.elementsEqual(confirm.utf8) else { throw DuressError("mismatch") }
        guard let duress else { throw DuressError("generic") }
        var session = try localKey()
        defer { for i in session.indices { session[i] = 0 } }
        // The task gets its own buffer in a box (as `verify`), zeroed here once it ends.
        let store = self.store, key = KeyBytes(Array(session))
        defer { key.zero() }
        if secondSession {
            try await Task.detached(priority: .userInitiated) {
                let wait = store.waitSeconds()
                if wait > 0 { throw AppPasswordError.wait(seconds: wait) }
                var opened = duress.tryOpen(password: current) ?? []
                defer { for i in opened.indices { opened[i] = 0 } }
                guard !opened.isEmpty, Envelope.same(opened, key.bytes) else { store.noteWrongTry(); throw AppPasswordError.wrongPassword }
                store.clearFailures()
                try duress.setup(realKey: key.bytes, appPassword: current, duressPassword: password, hours: hours,
                                 decoySession: true) { _ in }
            }.value
            return
        }
        let input = try await factorInput(keyFile: nil)
        try await Task.detached(priority: .userInitiated) {
            var opened = try await store.openKeepingFactors(password: current, factors: input)
            defer { opened.clear() }
            try duress.setup(realKey: opened.key, appPassword: current, duressPassword: password, hours: hours,
                             decoySession: false) { store in
                try DuressSamples.seed(store, real: real, random: SystemRandomSource(), now: Int64(Date().timeIntervalSince1970))
            }
        }.value
    }

    /// Removes the duress password and its vault (in a duress session: the plain "couldn't save", nothing removed).
    func removeDuress() throws {
        guard let duress else { throw DuressError("generic") }
        try duress.remove(decoySession: secondSession)
    }

    static var faceIDAvailable: Bool {
        var error: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }
}

/// Settings › Lock & security › Master password (UX 2026-11: no on/off switch; the password is set once, on the
/// one-time screen, and can then only be changed).
struct AppPasswordSection: View {
    let lock: AppLockModel
    @State private var on = AppPasswordStore.shared()?.isOn ?? false
    @State private var faceID = AppPasswordStore.shared()?.biometricOn ?? false
    /// The setup sheet, presented by SettingsView (see there).
    @Binding var showSetup: Bool
    @State private var dialog: String?   // "change"
    /// Recovery words (owner 2026-11-27): 1 asks the password to show them, 2 says none are kept, 3 asks the password
    /// to make new ones. The shown words live only in `shownWords` and go when the sheet closes.
    @State private var wordsStep = 0
    @State private var shownWords: [String]?
    @State private var current = ""
    @State private var new = ""
    @State private var confirm = ""
    @State private var message: String?
    /// Task 8: today's key file, picked before a change or turn-off when this iPhone does not remember it.
    @State private var keyFile: URL?
    @State private var pickingKeyFile = false
    @State private var afterPick: String?

    private var controller: AppPasswordController? {
        guard let store = AppPasswordStore.shared(), let kc = lock.keychain else { return nil }
        return AppPasswordController(store: store, keychain: kc, factors: lock.factors, secondSession: lock.secondSession)
    }

    /// Opens the "change" dialog (or a recovery-words password prompt: "words", "newWords"), after the key-file
    /// picker when today's key file is needed and not remembered.
    private func start(_ kind: String) {
        if controller?.needsKeyFilePick == true {
            afterPick = kind
            pickingKeyFile = true
        } else {
            showDialog(kind)
        }
    }

    private func showDialog(_ kind: String) {
        switch kind {
        case "words": wordsStep = 1
        case "newWords": wordsStep = 3
        default: dialog = kind
        }
    }

    /// A recovery-words alert's binding: dismissing it never resets a step another alert has already moved to.
    private func wordsBinding(_ step: Int) -> Binding<Bool> {
        Binding(get: { wordsStep == step }, set: { if !$0, wordsStep == step { wordsStep = 0; current = "" } })
    }

    private func reload() {
        on = AppPasswordStore.shared()?.isOn ?? false
        faceID = AppPasswordStore.shared()?.biometricOn ?? false
    }

    var body: some View {
        mainSection
        AppPasswordFactorSection(lock: lock, on: on, changed: reload)
    }

    private var mainSection: some View {
        Section {
            if on {
                if AppPasswordController.faceIDAvailable || faceID {
                    Toggle(String(localized: "Unlock with \(Biometry.current.name)"), isOn: Binding(get: { faceID }, set: { want in
                        do { try controller?.setFaceID(want); message = nil } catch { message = AppLockModel.message(for: error) }
                        reload()
                    }))
                }
                // Open point 1 (UX audit 2026-11-18): AutoFill cannot ask for the master password, so say so while
                // the biometric shortcut is off.
                if !faceID {
                    Text(AutoFillBiometryText.settingsNote(biometry: Biometry.current, setUp: Biometry.isSetUp))
                        .font(.footnote).foregroundStyle(Palette.secondaryText)
                        .accessibilityIdentifier("autofill-needs-biometry")
                }
                Button("Change master password") { start("change") }.foregroundStyle(Palette.accentText)
                recoveryWordsRow
                newWordsRow
                Button("Print emergency kit (phrase boxes blank)") { EmergencyKitDocument.print(EmergencyKitDocument.phoneFacts(), words: nil) }
                    .foregroundStyle(Palette.accentText)
            } else {
                Button("Set up master password") {
                    reload()   // the file decides: a half-done setup must not start again over a live file (a new phrase)
                    if !on { showSetup = true }
                }
                .foregroundStyle(Palette.accentText)
            }
        } header: {
            Text("Master password")
        } footer: {
            Text(message ?? (on ? AppPasswordRules.footerOn : AppPasswordRules.footerOff))
        }
        .listRowBackground(Palette.groupSurface)
        .onChange(of: showSetup) { _, open in if !open { reload() } }
        .sheet(isPresented: $pickingKeyFile, onDismiss: {
            if keyFile != nil, let next = afterPick { showDialog(next) }
            afterPick = nil
        }) {
            KeyFilePicker { url in keyFile = url }.ignoresSafeArea()
        }
        .alert(String(localized: "Change master password"), isPresented: Binding(
            get: { dialog != nil }, set: { if !$0 { dialog = nil; current = ""; new = ""; confirm = "" } })) {
            SecureField("Current master password", text: $current)
            SecureField("New master password", text: $new)
            SecureField("Confirm new master password", text: $confirm)
            Button(String(localized: "Change")) { submit() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(String(localized: "appPasswordSettings.changeNewWords", defaultValue: "You also get new recovery words. The old ones stop working."))
        }
    }

    /// "Recovery words": its password prompt and the words themselves; "Make new recovery words": the "none kept"
    /// explanation and its password prompt (each row carries its own modifiers, so the two sheets never share a view).
    private var recoveryWordsRow: some View {
        Button(RecoveryWordsText.button) { start("words") }
            .foregroundStyle(Palette.accentText)
            .accessibilityIdentifier("settings-recovery-words")
            .alert(RecoveryWordsText.button, isPresented: wordsBinding(1)) {
                SecureField("Current master password", text: $current)
                Button(String(localized: "Show")) { submitWords(new: false) }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(RecoveryWordsText.ask)
            }
            .sheet(isPresented: Binding(get: { shownWords != nil }, set: { if !$0 { shownWords = nil } })) {
                RecoveryWordsSheet(words: shownWords ?? []) { shownWords = nil }
            }
    }

    private var newWordsRow: some View {
        Button(RecoveryWordsText.new) { start("newWords") }
            .foregroundStyle(Palette.accentText)
            .accessibilityIdentifier("settings-recovery-words-new")
            .alert(RecoveryWordsText.button, isPresented: wordsBinding(2)) {
                Button(RecoveryWordsText.makeButton) { wordsStep = 0; start("newWords") }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(RecoveryWordsText.none)
            }
            .alert(RecoveryWordsText.new, isPresented: wordsBinding(3)) {
                SecureField("Current master password", text: $current)
                Button(RecoveryWordsText.makeButton) { submitWords(new: true) }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(RecoveryWordsText.newAsk)
            }
    }

    /// Shows the kept words (`new`: makes new ones first) after the current master password.
    private func submitWords(new: Bool) {
        let (cur, picked) = (current, keyFile)
        current = ""; keyFile = nil
        wordsStep = 0
        guard let controller else { return }
        Task {
            do {
                let phrase: String?
                if new {
                    phrase = try await controller.newWords(current: cur, keyFile: picked)
                } else {
                    phrase = try await controller.words(current: cur, keyFile: picked)
                }
                if let phrase {
                    message = nil
                    shownWords = phrase.split(separator: " ").map(String.init)
                } else {
                    wordsStep = 2
                }
            } catch {
                message = AppLockModel.message(for: error) ?? String(localized: "Cancelled.")
            }
            reload()
        }
    }

    /// "Change master password" (the only dialog: UX 2026-11 removed turning it off).
    private func submit() {
        let (cur, n, c, picked) = (current, new, confirm, keyFile)
        current = ""; new = ""; confirm = ""; keyFile = nil
        guard let controller else { return }
        if let p = AppPasswordRules.problem(n, confirm: c) { message = p; return }
        Task {
            do {
                try await controller.change(current: cur, new: n, keyFile: picked)
                message = String(localized: "appPasswordSettings.changedNewWords", defaultValue: "Master password changed. Open Recovery words to save your new words.")
            } catch {
                message = AppLockModel.message(for: error) ?? String(localized: "Cancelled.")
            }
            reload()
        }
    }
}

/// Settings › Master password › Recovery words (owner decision 2026-11-27, Android `strings_recovery_words.xml`).
enum RecoveryWordsText {
    static var button: String { String(localized: "appPasswordSettings.recoveryWords", defaultValue: "Recovery words") }
    static var ask: String { String(localized: "appPasswordSettings.recoveryWordsAsk", defaultValue: "Enter your master password to see this device's 24 recovery words.") }
    static var show: String { String(localized: "appPasswordSettings.recoveryWordsShow", defaultValue: "Write these words down or print them. They reset the master password on this device only.") }
    static var none: String { String(localized: "appPasswordSettings.recoveryWordsNone", defaultValue: "No recovery words are kept on this device yet. Make new words to see and save them. Your old words will stop working.") }
    static var new: String { String(localized: "appPasswordSettings.recoveryWordsNew", defaultValue: "Make new recovery words") }
    static var newAsk: String { String(localized: "appPasswordSettings.recoveryWordsNewAsk", defaultValue: "Your current recovery words will stop working. Enter your master password to make new ones.") }
    static var makeButton: String { String(localized: "appPasswordSettings.recoveryWordsMake", defaultValue: "Make new words") }
}

/// The kept recovery words, shown after the master password. They live only in the presenting view's state, which
/// drops them when this sheet closes; printing hands them straight to the print job, as at setup.
struct RecoveryWordsSheet: View {
    let words: [String]
    let close: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(RecoveryWordsText.show).foregroundStyle(Palette.secondaryText)
                    ForEach(Array(words.enumerated()), id: \.offset) { i, w in
                        Text("\(i + 1). \(w)").font(.body.monospaced())
                    }
                }
                .accessibilityIdentifier("recovery-words-list")
                Button("Print emergency kit with this phrase") {
                    EmergencyKitDocument.print(EmergencyKitDocument.phoneFacts(), words: words)
                }
                .foregroundStyle(Palette.accentText)
                .accessibilityIdentifier("recovery-words-print")
            }
            .navigationTitle(String(localized: "Your recovery phrase"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Close") { close() } }
            }
        }
    }
}

/// Task 8: Settings › App password › Key file and YubiKey, only while the app password is on (design §4.6/§4.7).
/// Every change asks for the current app password (and today's factors) and is checked before it is written.
struct AppPasswordFactorSection: View {
    let lock: AppLockModel
    let on: Bool
    /// The parent reloads its Face ID switch (Always ask removes the shortcut).
    let changed: @MainActor () -> Void

    enum Action: String, Identifiable {
        case addKeyFile, createKeyFile, addYubiKey, removeKeyFile, removeYubiKey
        var id: String { rawValue }
        var adds: Bool { self == .addKeyFile || self == .createKeyFile || self == .addYubiKey }
    }
    enum Pick: String, Identifiable { case newKeyFile, todaysKeyFile; var id: String { rawValue } }

    @State private var revision = 0
    @State private var action: Action?
    @State private var picking: Pick?
    @State private var afterPick: Action?
    /// The key file being added, and today's key file when it must be picked for a change.
    @State private var newKeyFile: URL?
    @State private var todaysKeyFile: URL?
    /// Which picker is (or was last) on screen, so its dismissal knows what comes next.
    @State private var pickStep: Pick?
    /// "Create key file…": the new KeePass XML 2.0 key file on its way to Files (dropped once saved or cancelled).
    @State private var newKeyFileContent: ExportedFile?
    @State private var savingKeyFile = false
    /// The slot "Add YubiKey" uses (2 by default, 1 selectable), as on Android and the Mac.
    @State private var slot = PhoneFactors.defaultSlot
    @State private var current = ""
    @State private var message: String?
    @State private var busy = false

    private var controller: AppPasswordController? {
        guard let store = AppPasswordStore.shared(), let kc = lock.keychain else { return nil }
        return AppPasswordController(store: store, keychain: kc, factors: lock.factors, secondSession: lock.secondSession)
    }

    private var specs: [FactorSpec] { _ = revision; return controller?.specs ?? [] }

    var body: some View {
        Section {
            if !on {
                Text(PhoneFactors.needsAppPassword).foregroundStyle(Palette.secondaryText)
            } else {
                let keySpec = specs.first { $0.kind == .keyFile }
                let yubiSpec = specs.first { $0.kind == .yubiKeyHMAC }
                // Android's order (canonical layout 2026-12-02): the key file's status, Add, Create (or Remove), then the
                // YubiKey's status, its slot and Add (or Remove), then "Always ask".
                LabeledContent(PhoneFactors.keyFile, value: keySpec != nil ? PhoneFactors.keyFileOn : PhoneFactors.keyFileNone)
                // As on Android, "Add key file…" also replaces a key file that is set.
                Button(PhoneFactors.addKeyFile) {
                    afterPick = .addKeyFile
                    pick(.newKeyFile)
                }
                .foregroundStyle(Palette.accentText).disabled(busy)
                if keySpec != nil {
                    Button(PhoneFactors.removeKeyFileTitle, role: .destructive) { begin(.removeKeyFile) }.disabled(busy)
                } else {
                    Button(PhoneFactors.createKeyFile) { createKeyFile() }
                        .foregroundStyle(Palette.accentText).disabled(busy || savingKeyFile)
                }
                LabeledContent(PhoneFactors.yubiKey, value: yubiSpec.map { PhoneFactors.yubiKeyOn(slot: $0.slot ?? PhoneFactors.defaultSlot) }
                                                         ?? PhoneFactors.yubiKeyNone)
                if yubiSpec != nil {
                    Button(PhoneFactors.removeYubiKeyTitle, role: .destructive) { begin(.removeYubiKey) }.disabled(busy)
                } else {
                    LabeledContent(PhoneFactors.slot) {
                        Picker(PhoneFactors.slot, selection: $slot) {
                            Text(verbatim: "1").tag(1)
                            Text(verbatim: "2").tag(2)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .fixedSize()
                    }
                    .disabled(busy)
                    Button(PhoneFactors.addYubiKey) { begin(.addYubiKey) }
                        .foregroundStyle(Palette.accentText).disabled(busy || !YubiKeyNFCReader.isAvailable)
                }
                let alwaysAsk = AppSettings.shared.factorsAlwaysAsk
                Toggle(PhoneFactors.alwaysAskTitle, isOn: Binding(get: { _ = revision; return AppSettings.shared.factorsAlwaysAsk },
                                                                  set: { setAlwaysAsk($0) }))
                    .disabled(specs.isEmpty && !alwaysAsk)
                Toggle(PhoneFactors.rememberLocation, isOn: Binding(get: { _ = revision; return AppSettings.shared.rememberKeyFile },
                                                                    set: { setRemember($0) }))
                    .disabled(busy)
                if busy { ProgressView() }
            }
        } header: {
            Text(PhoneFactors.section)
        } footer: {
            if on { Text(message ?? (PhoneFactors.hint + "\n\n" + PhoneFactors.yubiKeySetup + "\n\n" + PhoneFactors.alwaysAskNote)) }
        }
        .listRowBackground(Palette.groupSurface)
        .sheet(item: $picking, onDismiss: pickDismissed) { pick in
            KeyFilePicker { url in
                if pick == .newKeyFile { newKeyFile = url } else { todaysKeyFile = url }
            }
            .ignoresSafeArea()
        }
        // "Create key file…": Save to Files first (KeePass's `.keyx` name, as Android and the Mac suggest); the saved
        // copy is then read back and added, so the factor is exactly the file the person keeps.
        .fileExporter(isPresented: $savingKeyFile, document: newKeyFileContent, contentType: .data,
                      defaultFilename: PhoneFactors.newKeyFileName) { result in
            newKeyFileContent = nil
            switch result {
            case .success(let url):
                newKeyFile = url
                // The password dialog only once the Files sheet has gone (an alert over a closing sheet is dropped).
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(500))
                    if newKeyFile == url { action = .createKeyFile }
                }
            case .failure(let error):
                // Cancel in the Files sheet saves nothing and says nothing.
                if (error as? CocoaError)?.code != .userCancelled { message = PhoneFactors.keyFileUnwritable }
            }
        }
        .onChange(of: savingKeyFile) { _, saving in if !saving { newKeyFileContent = nil } }
        .alert(title(action), isPresented: Binding(get: { action != nil }, set: { if !$0 { action = nil; current = "" } }),
               presenting: action) { a in
            SecureField("Current master password", text: $current)
            Button(a.adds ? String(localized: "Add") : String(localized: "Remove"), role: a.adds ? nil : .destructive) { run(a) }
            Button("Cancel", role: .cancel) { newKeyFile = nil; todaysKeyFile = nil }
        } message: { a in
            Text(a.adds ? PhoneFactors.addConfirm : PhoneFactors.removeConfirm)
        }
    }

    /// A new random KeePass XML 2.0 key file (`KeyFile.newKeepassXMLv2`, the same as Android, Windows and the Mac),
    /// handed to Save to Files. Only the file holds it: the bytes are dropped once the exporter closes.
    private func createKeyFile() {
        message = nil
        do {
            newKeyFileContent = ExportedFile(data: try KeyFile.newKeepassXMLv2(random: SystemRandomSource()))
            savingKeyFile = true
        } catch {
            message = PhoneFactors.keyFileUnwritable
        }
    }

    private func title(_ a: Action?) -> String {
        switch a {
        case .addKeyFile: return PhoneFactors.addKeyFileTitle
        case .createKeyFile: return PhoneFactors.createKeyFileTitle
        case .addYubiKey: return PhoneFactors.addYubiKeyTitle
        case .removeKeyFile: return PhoneFactors.removeKeyFileTitle
        case .removeYubiKey: return PhoneFactors.removeYubiKeyTitle
        case nil: return ""
        }
    }

    /// The password dialog for `a`, after the picker when today's key file is needed and not remembered.
    private func begin(_ a: Action) {
        if a != .addKeyFile, a != .createKeyFile, todaysKeyFile == nil, controller?.needsKeyFilePick == true {
            afterPick = a
            pick(.todaysKeyFile)
        } else {
            action = a
        }
    }

    private func pick(_ step: Pick) {
        pickStep = step
        picking = step
    }

    /// After the new key file, today's key file when one is set and not remembered (Android's "Choose key file…" in
    /// the password dialog); then the password dialog. A cancelled picker ends the change.
    private func pickDismissed() {
        let step = pickStep
        pickStep = nil
        guard let next = afterPick else { return }
        afterPick = nil
        if next == .addKeyFile, step == .newKeyFile {
            guard newKeyFile != nil else { return }
            if todaysKeyFile == nil, controller?.needsKeyFilePick == true {
                afterPick = .addKeyFile
                // The next sheet once this one has gone.
                Task { @MainActor in pick(.todaysKeyFile) }
                return
            }
        } else if todaysKeyFile == nil {
            newKeyFile = nil
            return
        }
        action = next
    }

    private func run(_ a: Action) {
        let cur = current, picked = todaysKeyFile, file = newKeyFile, chosenSlot = slot
        let remember = AppSettings.shared.rememberKeyFile
        current = ""
        guard let controller else { return }
        busy = true; message = nil
        Task {
            do {
                switch a {
                case .addKeyFile:
                    guard let file else { break }
                    try await controller.addKeyFile(current: cur, file: file, remember: remember, keyFile: picked)
                    message = PhoneFactors.keyFileAdded(file.lastPathComponent)
                case .createKeyFile:
                    guard let file else { break }
                    try await controller.addKeyFile(current: cur, file: file, remember: remember, keyFile: picked)
                    message = PhoneFactors.keyFileCreated(file.lastPathComponent)
                case .addYubiKey:
                    try await controller.addYubiKey(current: cur, slot: chosenSlot, keyFile: picked)
                    message = PhoneFactors.yubiKeyAdded(slot: chosenSlot)
                case .removeKeyFile:
                    try await controller.removeFactor(.keyFile, current: cur, keyFile: picked)
                    message = PhoneFactors.keyFileRemoved
                case .removeYubiKey:
                    try await controller.removeFactor(.yubiKeyHMAC, current: cur, keyFile: picked)
                    message = PhoneFactors.yubiKeyRemoved
                }
            } catch {
                message = AppLockModel.message(for: error) ?? String(localized: "Cancelled.")
            }
            busy = false; newKeyFile = nil; todaysKeyFile = nil
            revision += 1
            changed()
        }
    }

    private func setRemember(_ on: Bool) {
        controller?.setRememberKeyFile(on)
        message = nil
        revision += 1
    }

    private func setAlwaysAsk(_ on: Bool) {
        do {
            try controller?.setAlwaysAsk(on)
            message = on ? String(localized: "factors.alwaysAskOn", defaultValue: "The key file / YubiKey is now asked at every unlock.") : nil
        } catch {
            message = AppLockModel.message(for: error) ?? String(localized: "Cancelled.")
        }
        revision += 1
        changed()
    }
}

/// Setting the master password (UX 2026-11): the password twice with the strength check, the 24 words, then
/// "I wrote them down" sets it. Nothing changes on disk until the last step, and then only after the new file was checked
/// with the password and the phrase (`AppPasswordController.commit`). The biometric shortcut is turned on with it
/// when the device has biometrics enrolled and the first page's switch is on (no prompt needed; it stays off if that
/// fails, and Settings has the switch). `required`: the one-time screen after unlocking the old way (`RootView`), with no Cancel.
struct AppPasswordSetupView: View {
    let controller: AppPasswordController
    var required = false
    /// Typing and each step count as activity for the idle lock (the required screen is not inside the vault's
    /// views, which report it).
    var onActivity: () -> Void = {}
    /// The app locks once the password is on: the open session still holds the old Keychain view.
    let onTurnedOn: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var step = 0
    @State private var password = ""
    @State private var confirm = ""
    @State private var prepared: (file: MasterKeyFile, phrase: String)?
    @State private var problem: String?
    @State private var busy = false
    /// The biometric shortcut, chosen under the password fields as on the Mac (on by default, owner UX 2026-11).
    @State private var useBiometric = true
    private let biometricAvailable = AppPasswordController.faceIDAvailable

    var body: some View {
        NavigationStack {
            Form {
                switch step {
                case 0:
                    if required {
                        Section {
                            Text(AppPasswordRules.whyText).foregroundStyle(Palette.secondaryText)
                        }
                    }
                    Section {
                        SecureField("Master password", text: $password).textContentType(.newPassword)
                        SecureField("Confirm master password", text: $confirm).textContentType(.newPassword)
                        if !password.isEmpty { LabeledContent("Strength", value: AppPasswordRules.label(password)) }
                        if biometricAvailable {
                            Toggle(String(localized: "Unlock with \(Biometry.current.name)"), isOn: $useBiometric)
                                .accessibilityIdentifier("setup-biometric-toggle")
                        }
                    } footer: {
                        Text(DeviceText.isPad ? String(localized: "ipad.appPasswordSettings.fromNowPasswordNot", defaultValue: "From now on this password, not the iPad passcode, opens LocalGateKeys.") : String(localized: "From now on this password, not the iPhone passcode, opens LocalGateKeys."))
                    }
                    Button("Continue") { prepare() }.disabled(busy)
                case 1:
                    Section {
                        Text(AppPasswordRules.phraseWarning).foregroundStyle(Palette.danger)
                        let words = prepared?.phrase.split(separator: " ").map(String.init) ?? []
                        ForEach(Array(words.enumerated()), id: \.offset) { i, w in
                            Text("\(i + 1). \(w)").font(.body.monospaced())
                        }
                    }
                    // The words go straight to the print job; nothing is stored, and the print sheet drops them.
                    Button("Print emergency kit with this phrase") {
                        EmergencyKitDocument.print(EmergencyKitDocument.phoneFacts(),
                                                   words: prepared?.phrase.split(separator: " ").map(String.init))
                    }
                    .foregroundStyle(Palette.accentText)
                    if biometricAvailable && useBiometric {
                        Text(AppPasswordRules.biometricOnText).font(.footnote).foregroundStyle(Palette.secondaryText)
                    }
                    // No words typed back (owner UX 2026-11-27): saving the words sets the password.
                    Button("I wrote them down") { commit() }.disabled(busy)
                default:
                    EmptyView()
                }
                if busy { ProgressView() }
                if let problem { Text(problem).foregroundStyle(Palette.danger) }
            }
            .navigationTitle(required ? String(localized: "Create your master password") : String(localized: "Master password"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !required {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { clear(); dismiss() }.disabled(busy) }
                }
            }
        }
        .interactiveDismissDisabled(required || busy || step > 0)
        .onChange(of: step) { onActivity() }
        .onChange(of: password) { onActivity() }
        .onChange(of: confirm) { onActivity() }
    }

    private func prepare() {
        if let p = AppPasswordRules.problem(password, confirm: confirm) { problem = p; return }
        busy = true; problem = nil
        let pw = password
        Task {
            do {
                prepared = try await controller.prepare(password: pw)
                // The password stays until the last step: the new file is checked with it before it is used.
                confirm = ""
                step = 1
            } catch {
                problem = AppLockModel.message(for: error) ?? String(localized: "Could not prepare the master password.")
            }
            busy = false
        }
    }

    private func commit() {
        guard let prepared, !busy else { return }
        busy = true; problem = nil
        let pw = password
        // The first page's switch (on by default) when the device has biometrics enrolled; Settings can change it later.
        let biometric = biometricAvailable && useBiometric
        Task {
            do {
                try await controller.commit(prepared.file, password: pw, phrase: prepared.phrase, biometric: biometric)
                finish()
            } catch {
                if controller.store.isOn {
                    // The file is in place: the password is on (the phrase shown is the one that works) and the next
                    // unlock finishes the rest. Never offer to set it again, which would replace the phrase.
                    finish()
                } else {
                    // Nothing changed: the old unlock still works, and the same words can be tried again.
                    problem = String(localized: "Could not set the master password. Nothing was changed. Try again.")
                }
            }
            busy = false
        }
    }

    private func clear() {
        prepared = nil
        password = ""; confirm = ""
    }

    private func finish() {
        clear()
        dismiss()
        onTurnedOn()
    }
}

/// Key bytes handed to a detached task: one buffer, shared by reference, zeroed in place by `zero()`.
private final class KeyBytes: @unchecked Sendable {
    private(set) var bytes: [UInt8]
    init(_ bytes: [UInt8]) { self.bytes = bytes }
    func zero() { for i in bytes.indices { bytes[i] = 0 } }
}
