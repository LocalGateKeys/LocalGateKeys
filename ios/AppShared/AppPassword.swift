#if os(iOS)
import Foundation
import Security
import LocalAuthentication
import LGKCore

/// The optional iPhone app password.
///
/// The file is the Mac's `master-key.json` format (LGKCore `MasterKeyFile` with its `RecoveryWrapper`, desktop
/// Argon2id t=3, 64 MiB, p=4), named `app-password.json` in the app-group container. The local key stays the same;
/// while the file exists the `.userPresence` Keychain item of the local key is gone, so the passcode cannot open it.
public enum AppPasswordError: Error, Equatable {
    /// The password is on and no Face ID shortcut is set up (or it was cancelled): type the password.
    case required
    case wrongPassword
    case wrongPhrase
    case wait(seconds: Int64)
    /// Face ID enrolment changed: the shortcut was removed.
    case biometricChanged
    /// The Face ID shortcut's Keychain item is not there (removed some other way, or not restored to this device).
    case biometricKeyMissing
    /// AutoFill without a Face ID shortcut: the app must be unlocked with the password first.
    case openAppFirst
    case corrupt
    /// Turning on while the file already exists (it would replace the recovery phrase).
    case alreadyOn
    /// AutoFill while the app password also asks for a key file or YubiKey and no Face ID shortcut is set up: an
    /// extension can read neither (no file picker, no reliable NFC sheet), so the app must be opened.
    case openAppForFactors
}

/// From the 5th consecutive wrong try: 30 s, doubling per further wrong try, at most 15 min (as Android).
public enum AppPasswordDelay {
    public static let freeTries = 4
    public static let firstDelay: Int64 = 30
    public static let maxDelay: Int64 = 15 * 60

    public static func seconds(failures: Int) -> Int64 {
        guard failures > freeTries else { return 0 }
        let steps = min(failures - freeTries - 1, 10)
        return min(firstDelay << Int64(steps), maxDelay)
    }

    public static func remaining(failures: Int, lastFailureAt: Int64, now: Int64) -> Int64 {
        let wait = seconds(failures: failures)
        guard wait > 0 else { return 0 }
        return max(wait - max(now - lastFailureAt, 0), 0)
    }

    /// As `remaining`, but a wall clock moved forward does not count as time passed: while the iPhone has not
    /// restarted (`sameBoot`, and the uptime did not go backwards) the elapsed time is the uptime's
    /// (`uptime - lastFailureUptime`). After a restart, or with no uptime stamp (`lastFailureUptime < 0`), the wall
    /// clock decides as before.
    public static func remaining(failures: Int, lastFailureAt: Int64, now: Int64,
                                 lastFailureUptime: Int64, uptime: Int64, sameBoot: Bool) -> Int64 {
        guard sameBoot, lastFailureUptime >= 0, uptime >= lastFailureUptime else {
            return remaining(failures: failures, lastFailureAt: lastFailureAt, now: now)
        }
        let wait = seconds(failures: failures)
        guard wait > 0 else { return 0 }
        return max(wait - (uptime - lastFailureUptime), 0)
    }
}

/// A clock a wall-clock change does not move: seconds since boot and which boot it is. The wrong-try delay uses it
/// so setting the date forward does not skip the wait.
public protocol AppPasswordBootClock: Sendable {
    /// Seconds since boot (`ProcessInfo.systemUptime`; time asleep does not count, which only makes the wait longer).
    var uptime: Int64 { get }
    /// This boot's identifier (`kern.bootsessionuuid`), nil when unknown.
    var bootID: String? { get }
}

public struct SystemBootClock: AppPasswordBootClock {
    public init() {}
    public var uptime: Int64 { Int64(ProcessInfo.processInfo.systemUptime) }
    public var bootID: String? {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else { return nil }
        let id = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return id.isEmpty ? nil : id
    }
}

/// Whether the app password is on, read from disk (no global state). Used by `VaultSlot.accessFlags`.
public enum AppPasswordMode {
    /// A new install held for its first master password (`SystemUnlocker`): the local key is in memory only, and the
    /// sync slots written meanwhile get no `.userPresence`, as in password mode, so setting the password never asks
    /// for Face ID or the passcode. Main app process only; cleared at lock.
    nonisolated(unsafe) public static var newInstallSetup = false

    public static var isOn: Bool {
        guard let url = AppPasswordStore.defaultURL else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }
}

/// The Face ID shortcut: a Keychain item `WhenUnlockedThisDeviceOnly` + `.biometryCurrentSet` (no passcode), in the
/// group shared with AutoFill. A new face or finger makes it unreadable.
public protocol AppPasswordBiometricStore: AnyObject, Sendable {
    func store(_ key: [UInt8]) throws
    /// Reads with an already evaluated biometric context (no second prompt).
    func load(context: LAContext) throws -> [UInt8]
    func remove() throws
    var exists: Bool { get }
}

public final class PhoneBiometricKeyStore: AppPasswordBiometricStore, @unchecked Sendable {
    public static let service = "com.localgatekeys.app.biometric"
    public static let account = "local-key"
    let accessGroup: String?

    public init(accessGroup: String? = AppGroup.keychainAccessGroup) { self.accessGroup = accessGroup }

    private func base() -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Self.service,
                                kSecAttrAccount as String: Self.account,
                                kSecAttrSynchronizable as String: false,
                                kSecUseDataProtectionKeychain as String: true]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func store(_ key: [UInt8]) throws {
        try remove()   // access control cannot be updated in place
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       .biometryCurrentSet, nil) else { throw KeychainVaultError.accessControl }
        var q = base()
        q[kSecValueData as String] = Data(key)
        q[kSecAttrAccessControl as String] = ac
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else { throw KeychainVaultError.status(st) }
    }

    public func load(context: LAContext) throws -> [UInt8] {
        var q = base()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        switch st {
        case errSecSuccess:
            guard let d = out as? Data else { throw KeychainVaultError.status(st) }
            return Array(d)
        // An item whose biometric set changed can no longer be read, but it is still listed (attributes only). An item
        // that is not there at all was removed some other way (review L1): never reported as "Face ID changed".
        case errSecItemNotFound: throw exists ? AppPasswordError.biometricChanged : AppPasswordError.biometricKeyMissing
        case errSecAuthFailed, errSecInvalidData: throw AppPasswordError.biometricChanged
        case errSecUserCanceled: throw LAError(.userCancel)
        default: throw KeychainVaultError.status(st)
        }
    }

    public func remove() throws {
        let st = SecItemDelete(base() as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw KeychainVaultError.status(st) }
    }

    /// Attributes only, with a context that forbids UI.
    public var exists: Bool {
        let noUI = LAContext()
        noUI.interactionNotAllowed = true
        var q = base()
        q[kSecUseAuthenticationContext as String] = noUI
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        return st == errSecSuccess || st == errSecInteractionNotAllowed
    }
}

/// Serves `.localKey` from memory and delegates every other slot (the iPhone twin of the Mac's `MemoryKeyVault`).
/// `clear()` (at lock) overwrites the held key with zeros; reads of `.localKey` return nil afterwards.
public final class AppPasswordKeyVault: KeychainVault, @unchecked Sendable {
    private var key: [UInt8]
    private var cleared = false
    private let guardLock = NSLock()
    public let base: any KeychainVault
    public init(localKey: [UInt8], base: any KeychainVault) { self.key = localKey; self.base = base }

    deinit { clear() }

    /// Zeroes the key in place (the buffer this vault owns; copies already handed out are the caller's).
    public func clear() {
        guardLock.lock(); defer { guardLock.unlock() }
        key.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress else { return }
            _ = memset_s(p, raw.count, 0, raw.count)
        }
        cleared = true
    }

    public var isCleared: Bool { guardLock.lock(); defer { guardLock.unlock() }; return cleared }

    /// For tests: the bytes currently held (zeros after `clear()`).
    var heldBytes: [UInt8] { guardLock.lock(); defer { guardLock.unlock() }; return key }

    public func read(_ slot: VaultSlot) throws -> [UInt8]? {
        guard slot == .localKey else { return try base.read(slot) }
        guardLock.lock(); defer { guardLock.unlock() }
        return cleared ? nil : Array(key)
    }
    public func write(_ slot: VaultSlot, _ bytes: [UInt8]) throws {
        guard slot != .localKey else { return }   // never persisted in password mode
        try base.write(slot, bytes)
    }
    public func delete(_ slot: VaultSlot) throws { guard slot != .localKey else { return }; try base.delete(slot) }
}

/// `app-password.json`, the wrong-try count and the Face ID shortcut. Never logs or stores a password or phrase.
public final class AppPasswordStore: @unchecked Sendable {
    public static let fileName = "app-password.json"
    static let failuresKey = "settings.unlockFailures"
    static let failureAtKey = "settings.unlockFailureAt"
    static let failureUptimeKey = "settings.unlockFailureUptime"
    static let failureBootKey = "settings.unlockFailureBoot"

    public static var defaultURL: URL? { AppGroup.containerURL?.appendingPathComponent(fileName) }

    public let url: URL
    public let biometric: any AppPasswordBiometricStore
    private let defaults: UserDefaults
    private let now: @Sendable () -> Int64
    private let bootClock: any AppPasswordBootClock
    /// `.default` (desktop) in the app; tests pass a cheaper one.
    private let params: MasterKeyFile.KDFParams

    public init(url: URL, biometric: any AppPasswordBiometricStore, defaults: UserDefaults,
                params: MasterKeyFile.KDFParams = .default,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) },
                bootClock: any AppPasswordBootClock = SystemBootClock()) {
        self.url = url; self.biometric = biometric; self.defaults = defaults; self.params = params; self.now = now
        self.bootClock = bootClock
    }

    /// The app's store, or nil without the app-group container (unsigned builds).
    public static func shared() -> AppPasswordStore? {
        guard let url = defaultURL else { return nil }
        return AppPasswordStore(url: url, biometric: PhoneBiometricKeyStore(),
                                defaults: UserDefaults(suiteName: AppGroup.identifier) ?? .standard)
    }

    public var isOn: Bool { FileManager.default.fileExists(atPath: url.path) }
    public var biometricOn: Bool { isOn && biometric.exists }
    /// The key-file / YubiKey factors of the file (public specs only), empty without a file or for version 1.
    public var factorSpecs: [FactorSpec] { (try? readFile())?.factors ?? [] }
    public var hasFactors: Bool { !factorSpecs.isEmpty }

    public func readFile() throws -> MasterKeyFile {
        guard let data = FileManager.default.contents(atPath: url.path) else { throw AppPasswordError.required }
        do { return try JSONDecoder().decode(MasterKeyFile.self, from: data) } catch { throw AppPasswordError.corrupt }
    }

    public func write(_ file: MasterKeyFile) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = .sortedKeys
        try enc.encode(file).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// Where a new master password's file waits while it is checked (`writeVerified`); never read by an unlock.
    public var stagingURL: URL { url.appendingPathExtension("pending") }

    /// Turning on, step 2 (UX 2026-11, the master password every install gets): the file is written beside the live
    /// one, read back from disk and opened with `password` and with `phrase`; only when both give `localKey` does
    /// `beforeLive` run (the Keychain journal's mark) and the file move into place, which is the moment password mode
    /// starts. Until that move nothing about the passcode unlock has changed: an error or a kill leaves at most the
    /// staging file, which the next try replaces. Never replaces a live file (`moveItem` refuses one). Argon2id runs
    /// once on the calling thread (call it detached). A check that fails throws `sealCheckFailed`.
    public func writeVerified(_ file: MasterKeyFile, localKey: [UInt8], password: String, phrase: String,
                              beforeLive: () throws -> Void) throws {
        guard !isOn else { throw AppPasswordError.alreadyOn }
        let fm = FileManager.default
        try? fm.removeItem(at: stagingURL)
        let enc = JSONEncoder()
        enc.outputFormatting = .sortedKeys
        try enc.encode(file).write(to: stagingURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        do {
            guard let data = fm.contents(atPath: stagingURL.path),
                  let back = try? JSONDecoder().decode(MasterKeyFile.self, from: data),
                  let wrapper = back.recovery else { throw Self.sealCheckFailed }
            var byPassword: [UInt8]
            do { byPassword = try back.open(password: password) } catch { throw Self.sealCheckFailed }
            defer { for i in byPassword.indices { byPassword[i] = 0 } }
            var entropy: Data
            do { entropy = try BIP39.entropy(from: phrase) } catch { throw Self.sealCheckFailed }
            defer { entropy.resetBytes(in: 0..<entropy.count) }
            var byPhrase: [UInt8]
            do { byPhrase = try RecoveryWrapper.open(wrapper, entropy: entropy) } catch { throw Self.sealCheckFailed }
            defer { for i in byPhrase.indices { byPhrase[i] = 0 } }
            guard Self.same(byPassword, localKey), Self.same(byPhrase, localKey) else { throw Self.sealCheckFailed }
            try beforeLive()
            try fm.moveItem(at: stagingURL, to: url)
        } catch {
            try? fm.removeItem(at: stagingURL)
            throw error
        }
    }

    /// Constant-time comparison of two keys.
    static func same(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        var diff: UInt8 = a.count == b.count ? 0 : 1
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0 && !a.isEmpty
    }

    public func waitSeconds() -> Int64 {
        let boot = bootClock.bootID
        let stampBoot = defaults.string(forKey: ProfileScope.key(Self.failureBootKey))
        let stampUptime: Int64 = defaults.object(forKey: ProfileScope.key(Self.failureUptimeKey)) == nil
            ? -1 : Int64(defaults.integer(forKey: ProfileScope.key(Self.failureUptimeKey)))
        return AppPasswordDelay.remaining(failures: defaults.integer(forKey: ProfileScope.key(Self.failuresKey)),
                                          lastFailureAt: Int64(defaults.integer(forKey: ProfileScope.key(Self.failureAtKey))), now: now(),
                                          lastFailureUptime: stampUptime, uptime: bootClock.uptime,
                                          sameBoot: boot != nil && boot == stampBoot)
    }

    private func counted(_ wrong: AppPasswordError, _ body: () throws -> [UInt8]) throws -> [UInt8] {
        let wait = waitSeconds()
        if wait > 0 { throw AppPasswordError.wait(seconds: wait) }
        do {
            let key = try body()
            if defaults.integer(forKey: ProfileScope.key(Self.failuresKey)) != 0 { defaults.set(0, forKey: ProfileScope.key(Self.failuresKey)) }
            return key
        } catch MasterKeyError.wrongPassword {
            noteFailure(); throw wrong
        } catch let e as RecoveryPhraseError {
            noteFailure()
            if e == .notThisVault { throw AppPasswordError.wrongPhrase }
            throw e
        }
    }

    /// A wrong try counted outside `open` (the duress password change, a refused unlock while the real vault is held).
    public func noteWrongTry() { noteFailure() }

    /// The wrong tries counted so far.
    public var failureCount: Int { defaults.integer(forKey: ProfileScope.key(Self.failuresKey)) }

    /// A right password refused (the real one while it is held): counted as one more wrong try after `previous`, the
    /// count before the try (a right `open` reset it), so the delay grows exactly as for a wrong guess.
    public func noteWrongTry(after previous: Int) {
        defaults.set(previous, forKey: ProfileScope.key(Self.failuresKey))
        noteFailure()
    }

    /// A right password checked outside `open`: the wrong-try count starts again.
    public func clearFailures() {
        if defaults.integer(forKey: ProfileScope.key(Self.failuresKey)) != 0 { defaults.set(0, forKey: ProfileScope.key(Self.failuresKey)) }
    }

    private func noteFailure() {
        defaults.set(Int(now()), forKey: ProfileScope.key(Self.failureAtKey))
        defaults.set(Int(bootClock.uptime), forKey: ProfileScope.key(Self.failureUptimeKey))
        if let boot = bootClock.bootID {
            defaults.set(boot, forKey: ProfileScope.key(Self.failureBootKey))
        } else {
            defaults.removeObject(forKey: ProfileScope.key(Self.failureBootKey))
        }
        defaults.set(defaults.integer(forKey: ProfileScope.key(Self.failuresKey)) + 1, forKey: ProfileScope.key(Self.failuresKey))
    }

    /// The local key; Argon2id runs on the calling thread (call it off the main actor). A file with key-file /
    /// YubiKey factors (`MasterKeyFile` v2) throws `FactorError.required` here: use `open(password:factors:)`.
    public func open(password: String) throws -> [UInt8] {
        let file = try readFile()
        return try counted(.wrongPassword) { try file.open(password: password) }
    }

    /// The local key of a file that may have factors: the wait and the file itself (password length, version/factors
    /// consistency) are checked first, so a malformed file never asks for a YubiKey touch; then the factors are taken
    /// from `factors` and checked (`FactorError.required` / `.mismatch`, never counted as a wrong try), then Argon2id
    /// runs on the calling task (call it detached).
    public func open(password: String, factors: FactorSecrets) async throws -> [UInt8] {
        let file = try readFile()
        let wait = waitSeconds()
        if wait > 0 { throw AppPasswordError.wait(seconds: wait) }
        let specs = try file.factorsForUnlock(password: password)
        var secrets = try await CompositeKey.secrets(for: specs, from: factors)
        defer { for i in secrets.indices { for j in secrets[i].indices { secrets[i][j] = 0 } } }
        return try counted(.wrongPassword) { try file.open(password: password, secrets: secrets) }
    }

    /// A password check that keeps what it opened: the local key, the file, its factors and their secrets (list
    /// order), and what supplied them (its YubiKey responder answers a renewed challenge). `clear()` zeroes the key
    /// and the secrets.
    public struct Opened: Sendable {
        public var key: [UInt8]
        public let file: MasterKeyFile
        public let specs: [FactorSpec]
        public var secrets: [[UInt8]]
        public let input: FactorSecrets
        public mutating func clear() {
            for i in key.indices { key[i] = 0 }
            for i in secrets.indices { for j in secrets[i].indices { secrets[i][j] = 0 } }
        }
    }

    /// `open(password:factors:)` keeping the factors (the same order of checks: the wait, the file, the factors,
    /// then Argon2id on the calling task). Settings uses it before a change, so a YubiKey is touched once for the
    /// check and once more for its renewed challenge.
    public func openKeepingFactors(password: String, factors: FactorSecrets) async throws -> Opened {
        let file = try readFile()
        let wait = waitSeconds()
        if wait > 0 { throw AppPasswordError.wait(seconds: wait) }
        let specs = try file.factorsForUnlock(password: password)
        var secrets: [[UInt8]] = []
        if !specs.isEmpty { secrets = try await CompositeKey.secrets(for: specs, from: factors) }
        do {
            let key = try counted(.wrongPassword) { try file.open(password: password, secrets: secrets) }
            return Opened(key: key, file: file, specs: specs, secrets: secrets, input: factors)
        } catch {
            for i in secrets.indices { for j in secrets[i].indices { secrets[i][j] = 0 } }
            throw error
        }
    }

    /// The seal of a rewritten password wrapper did not open again to the same local key: nothing was written.
    public static let sealCheckFailed = LocalStoreError.corrupt("sealed app password file")

    /// Rewrites only the password wrapper of `opened` (same local key, the recovery wrapper carried over) under
    /// `password` with its factors minus `dropping` plus `added` (just enrolled, list order key file first). A kept
    /// YubiKey answers a new challenge through `opened.input.yubiKey` (COMPOSITE_KEY_V1 §1.2: renewed whenever the
    /// wrapper is rewritten). Verify before commit: the new file is opened again with the password and the secrets
    /// still in memory and must give the same local key before it replaces the old one (Mac `checkSealed`). No
    /// factors left: version 1 again. Argon2id runs twice on the calling task (call it detached). Returns the specs.
    @discardableResult
    public func rewrap(_ opened: Opened, password: String, dropping: FactorKind? = nil,
                       added: (specs: [FactorSpec], secrets: [[UInt8]]) = ([], []),
                       random: any RandomSource) async throws -> [FactorSpec] {
        var specs: [FactorSpec] = [], secrets: [[UInt8]] = []
        defer { for i in secrets.indices { for j in secrets[i].indices { secrets[i][j] = 0 } } }
        for (spec, secret) in zip(opened.specs, opened.secrets)
        where spec.kind != dropping && !added.specs.contains(where: { $0.kind == spec.kind }) {
            if spec.kind == .yubiKeyHMAC {
                guard let respond = opened.input.yubiKey, let slot = spec.slot else { throw FactorError.required([.yubiKeyHMAC]) }
                let fresh = try await CompositeKey.enrolYubiKey(slot: slot, random: random, respond: respond)
                specs.append(fresh.spec); secrets.append(fresh.secret)
            } else {
                specs.append(spec); secrets.append(secret)
            }
        }
        specs += added.specs; secrets += added.secrets
        let rank: (FactorSpec) -> Int = { $0.kind == .keyFile ? 0 : 1 }
        let order = specs.indices.sorted { rank(specs[$0]) < rank(specs[$1]) }
        specs = order.map { specs[$0] }; secrets = order.map { secrets[$0] }
        var out = try MasterKeyFile.seal(localKey: opened.key, password: password, params: params, random: random,
                                         factors: specs, secrets: secrets)
        out.recovery = opened.file.recovery
        var reopened: [UInt8]
        do { reopened = try out.open(password: password, secrets: secrets) } catch { throw Self.sealCheckFailed }
        defer { for i in reopened.indices { reopened[i] = 0 } }
        var diff: UInt8 = reopened.count == opened.key.count ? 0 : 1
        for (a, b) in zip(reopened, opened.key) { diff |= a ^ b }
        guard diff == 0 else { throw Self.sealCheckFailed }
        try write(out)
        return specs
    }

    public func open(phrase: String) throws -> [UInt8] {
        let file = try readFile()
        guard let wrapper = file.recovery else { throw AppPasswordError.corrupt }
        return try counted(.wrongPhrase) {
            var entropy = try BIP39.entropy(from: phrase)
            defer { entropy.resetBytes(in: 0..<entropy.count) }
            return try RecoveryWrapper.open(wrapper, entropy: entropy)
        }
    }

    /// Turning on, step 1: the file and the phrase to show once. Nothing is written.
    public func prepare(localKey: [UInt8], password: String, random: any RandomSource) throws -> (file: MasterKeyFile, phrase: String) {
        var file = try MasterKeyFile.seal(localKey: localKey, password: password, params: params, random: random)
        var entropy = Data(random.bytes(count: 32))
        defer { entropy.resetBytes(in: 0..<entropy.count) }
        file.recovery = try RecoveryWrapper.seal(localKey: localKey, entropy: entropy, random: random)
        return (file, try BIP39.phrase(entropy: entropy))
    }

    /// A new password wrapper without factors (version 1); the recovery wrapper is kept. This is the recovery-phrase
    /// reset: it drops any key-file / YubiKey factors (the phrase is the way back when one is lost). A password change
    /// on a file with factors uses `withNewPassword(_:localKey:password:random:factors:)`.
    public func withNewPassword(_ file: MasterKeyFile, localKey: [UInt8], password: String, random: any RandomSource) throws -> MasterKeyFile {
        var out = try MasterKeyFile.seal(localKey: localKey, password: password, params: params, random: random)
        out.recovery = file.recovery
        return out
    }

    /// A new password wrapper that keeps the file's factors: the same key file (checked) and, for a YubiKey, its
    /// answer to the old challenge, then a new challenge (renewed whenever the wrapper is rewritten). The recovery
    /// wrapper is kept. Without factors this is the version-1 `withNewPassword`.
    public func withNewPassword(_ file: MasterKeyFile, localKey: [UInt8], password: String, random: any RandomSource,
                                factors: FactorSecrets) async throws -> MasterKeyFile {
        var renewed = try await CompositeKey.renewed(file.factors ?? [], with: factors, random: random)
        defer { for i in renewed.secrets.indices { for j in renewed.secrets[i].indices { renewed.secrets[i][j] = 0 } } }
        var out = try MasterKeyFile.seal(localKey: localKey, password: password, params: params, random: random,
                                         factors: renewed.specs, secrets: renewed.secrets)
        out.recovery = file.recovery
        return out
    }

    /// AutoFill with the app password on (the extension has no password field, no key-file picker and no reliable NFC
    /// sheet): only the Face ID shortcut opens the vault there. "Always ask for the key file / YubiKey" (`alwaysAsk`)
    /// deletes the shortcut while factors are set. Without the shortcut: `openAppForFactors` when the file has a key
    /// file or YubiKey, else `openAppFirst`.
    public func autoFillGate(alwaysAsk: Bool, duress: PhoneDuress? = PhoneDuress.shared()) throws {
        // Sub-plan 08: while the real vault is held after a duress unlock, AutoFill and passkeys offer nothing.
        if let duress, duress.servicesBlocked() { throw AppPasswordError.openAppFirst }
        let factored = hasFactors
        if alwaysAsk, factored { try? biometric.remove() }
        guard biometricOn else { throw factored ? AppPasswordError.openAppForFactors : AppPasswordError.openAppFirst }
    }

    // MARK: Recovery words kept for Settings (owner decision 2026-11-27, Android `AppPasswordLock.writeWords`)

    public static let wordsFileName = "recovery-words.bin"

    /// This device's recovery words, sealed with the local key (LGKCore `RecoveryWords`), beside the password file.
    /// Device-local: excluded from backups and never synced.
    public var wordsURL: URL { url.deletingLastPathComponent().appendingPathComponent(Self.wordsFileName) }

    /// Keeps `phrase` (sealed with `localKey`) so Settings can show it again. Written only while the device is
    /// unlocked (Settings or setup, in the foreground), so it gets complete file protection.
    public func writeWords(localKey: [UInt8], phrase: String, random: any RandomSource) throws {
        let sealed = try RecoveryWords.seal(localKey: localKey, phrase: phrase, random: random)
        try Data(sealed).write(to: wordsURL, options: [.atomic, .completeFileProtection])
        var target = wordsURL
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? target.setResourceValues(values)
    }

    /// The kept words, or nil when none are kept (a setup from before 2026-11-27), the file is damaged or sealed with
    /// another key, or they no longer open this file's recovery wrapper to `localKey` (an interrupted change): then
    /// Settings offers new words instead.
    public func readWords(localKey: [UInt8]) -> String? {
        guard let data = FileManager.default.contents(atPath: wordsURL.path),
              let phrase = RecoveryWords.open(localKey: localKey, bytes: Array(data)),
              let file = try? readFile(), let wrapper = file.recovery,
              var entropy = try? BIP39.entropy(from: phrase) else { return nil }
        defer { entropy.resetBytes(in: 0..<entropy.count) }
        guard var opened = try? RecoveryWrapper.open(wrapper, entropy: entropy) else { return nil }
        defer { for i in opened.indices { opened[i] = 0 } }
        return Self.same(opened, localKey) ? phrase : nil
    }

    /// A new recovery wrapper (the password wrapper and factors unchanged), written, read back from disk and checked
    /// (same password wrapper, the new phrase opens it to `localKey`), then the words are kept. The old phrase stops
    /// working. Returns the new phrase. A failed check throws `sealCheckFailed`. Call it off the main actor.
    public func renewWords(localKey: [UInt8], random: any RandomSource) throws -> String {
        let file = try readFile()
        // Never wrap another key: the old wrapper's `vault_key` opens only with this file's local key.
        if let old = file.recovery {
            guard var derived = try? RecoveryWrapper.vaultKey(for: old, localKey: localKey) else { throw Self.sealCheckFailed }
            derived.wipe()
        }
        let created = try file.withNewPhrase(localKey: localKey, random: random)
        try write(created.file)
        guard let back = try? readFile(), back == created.file, back.samePasswordWrapper(as: file),
              let wrapper = back.recovery, var entropy = try? BIP39.entropy(from: created.phrase) else { throw Self.sealCheckFailed }
        defer { entropy.resetBytes(in: 0..<entropy.count) }
        guard var opened = try? RecoveryWrapper.open(wrapper, entropy: entropy) else { throw Self.sealCheckFailed }
        defer { for i in opened.indices { opened[i] = 0 } }
        guard Self.same(opened, localKey) else { throw Self.sealCheckFailed }
        try writeWords(localKey: localKey, phrase: created.phrase, random: random)
        return created.phrase
    }

    /// Erase and turn-off: the shortcut, then the words and the file. True when everything is gone.
    @discardableResult
    public func removeAll() -> Bool {
        var ok = true
        try? FileManager.default.removeItem(at: stagingURL)   // a setup that never went live
        if FileManager.default.fileExists(atPath: wordsURL.path) {
            do { try FileManager.default.removeItem(at: wordsURL) } catch { ok = false }
        }
        do { try biometric.remove() } catch { ok = false }
        if isOn { do { try FileManager.default.removeItem(at: url) } catch { ok = false } }
        return ok
    }
}

/// Where a slot's bytes wait while `reprotect` replaces its item, so a crash between the delete and the add loses
/// nothing; `pending` stays set from the start of a mode change (`begin`) until `reprotect` finished.
public protocol AppPasswordReprotectJournal: AnyObject, Sendable {
    func save(_ slot: VaultSlot, _ bytes: [UInt8]) throws
    func load(_ slot: VaultSlot) throws -> [UInt8]?
    func remove(_ slot: VaultSlot) throws
    func isPending() throws -> Bool
    func setPending(_ on: Bool) throws
}

/// The journal in the Keychain: its own service, `WhenUnlockedThisDeviceOnly` without `.userPresence` (the slots it
/// holds are sync state, no vault secret), never synchronised.
public final class KeychainReprotectJournal: AppPasswordReprotectJournal, @unchecked Sendable {
    public static let service = "com.localgatekeys.reprotect"
    static let pendingAccount = "pending"
    let accessGroup: String?

    public init(accessGroup: String? = AppGroup.keychainAccessGroup) { self.accessGroup = accessGroup }

    private func base(_ account: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Self.service,
                                kSecAttrAccount as String: account,
                                kSecAttrSynchronizable as String: false,
                                kSecUseDataProtectionKeychain as String: true]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    private func put(_ account: String, _ bytes: [UInt8]) throws {
        let st = SecItemUpdate(base(account) as CFDictionary, [kSecValueData as String: Data(bytes)] as CFDictionary)
        if st == errSecSuccess { return }
        guard st == errSecItemNotFound else { throw KeychainVaultError.status(st) }
        var q = base(account)
        q[kSecValueData as String] = Data(bytes)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(q as CFDictionary, nil)
        guard added == errSecSuccess else { throw KeychainVaultError.status(added) }
    }

    private func get(_ account: String) throws -> [UInt8]? {
        var q = base(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess, let d = out as? Data else { throw KeychainVaultError.status(st) }
        return Array(d)
    }

    private func drop(_ account: String) throws {
        let st = SecItemDelete(base(account) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw KeychainVaultError.status(st) }
    }

    public func save(_ slot: VaultSlot, _ bytes: [UInt8]) throws { try put("slot." + slot.rawValue, bytes) }
    public func load(_ slot: VaultSlot) throws -> [UInt8]? { try get("slot." + slot.rawValue) }
    public func remove(_ slot: VaultSlot) throws { try drop("slot." + slot.rawValue) }
    public func isPending() throws -> Bool { try get(Self.pendingAccount) != nil }
    public func setPending(_ on: Bool) throws {
        if on { try put(Self.pendingAccount, [1]) } else { try drop(Self.pendingAccount) }
    }
}

/// Re-adds every passcode-protected slot except the local key with the access flags of the current mode
/// (`VaultSlot.accessFlags`): `[]` while the app password is on, so sync reads never show a passcode prompt;
/// `.userPresence` again after it is turned off. `keychain` must be readable now (the unlocked app's).
///
/// Crash-safe: a slot's bytes go into the journal before its item is deleted and re-added, and leave it after;
/// `recover` adds back an item a crash left deleted. A mode change calls `begin` before it touches anything, and
/// `repairAtUnlock` (every unlock, both modes) re-runs `reprotect` while that mark is still set.
public enum AppPasswordKeychainMigration {
    static var slots: [VaultSlot] {
        VaultSlot.allCases.filter { $0 != .localKey && !VaultSlot.deviceUnlocked.contains($0) && !VaultSlot.fillMarker.contains($0) }
    }

    /// Marks a mode change as started (before the password file is written or removed).
    public static func begin(journal: any AppPasswordReprotectJournal = KeychainReprotectJournal()) throws {
        try journal.setPending(true)
    }

    public static func reprotect(_ keychain: any KeychainVault,
                                 journal: any AppPasswordReprotectJournal = KeychainReprotectJournal()) throws {
        try journal.setPending(true)
        try recover(keychain, journal: journal)
        for slot in slots {
            guard let bytes = try keychain.read(slot) else { continue }
            try journal.save(slot, bytes)
            try keychain.delete(slot)
            try keychain.write(slot, bytes)
            try journal.remove(slot)
        }
        try journal.setPending(false)
    }

    /// A slot left in the journal: its item is added back if a crash left it deleted; then the journal copy goes.
    public static func recover(_ keychain: any KeychainVault, journal: any AppPasswordReprotectJournal) throws {
        for slot in slots {
            guard let bytes = try journal.load(slot) else { continue }
            if try keychain.read(slot) == nil { try keychain.write(slot, bytes) }
            try journal.remove(slot)
        }
    }

    /// At every unlock, before the store opens: finishes a mode change a crash or an error interrupted, for the mode
    /// the password file says (idempotent). With nothing pending no item is rewritten, so AutoFill never finds a
    /// counter item missing during an ordinary unlock.
    public static func repairAtUnlock(_ keychain: any KeychainVault,
                                      journal: any AppPasswordReprotectJournal = KeychainReprotectJournal()) throws {
        if try journal.isPending() {
            try reprotect(keychain, journal: journal)
        } else {
            try recover(keychain, journal: journal)
        }
    }
}
#endif
