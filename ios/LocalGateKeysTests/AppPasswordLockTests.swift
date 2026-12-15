import XCTest
import LocalAuthentication
import AppShared
@testable import LocalGateKeys

/// Task 7 (mirrors android AppPasswordLockModelTest): the lock model in password mode.
@MainActor
final class AppPasswordLockTests: XCTestCase {
    final class PasswordUnlocker: Unlocking {
        let store = MemoryStore()
        var keychain: (any KeychainVault)? = InMemoryKeychainVault()
        var passwordOn = true
        var biometricShortcut = false
        var canSetPassword = false
        var systemCalls = 0
        var calls: [String] = []
        var failWith: (any Error)?
        func unlock(reason: String) async throws -> any ItemStore {
            systemCalls += 1
            if let failWith { throw failWith }
            return store
        }
        func unlock(password: String) async throws -> any ItemStore {
            calls.append("password")
            if let failWith { throw failWith }
            return store
        }
        func recover(phrase: String, newPassword: String) async throws -> any ItemStore {
            calls.append("recovery")
            if let failWith { throw failWith }
            return store
        }
        func lock() {}
    }

    func model(_ u: PasswordUnlocker) -> AppLockModel {
        let clock = TestClock(1_790_000_000)
        return AppLockModel(unlocker: u, clock: clock, scheduler: ManualScheduler(clock: clock),
                            settings: AppSettings(defaults: scratchDefaults("apl")),
                            clipboard: nil, eraser: FakeEraser())
    }

    func test_password_on_without_shortcut_never_prompts() async {
        let u = PasswordUnlocker()
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(u.systemCalls, 0, "no passcode or Face ID prompt")
        XCTAssertTrue(m.needsPassword)
        XCTAssertEqual(m.state, .locked)
        await m.unlock(password: "secret words")
        XCTAssertEqual(u.calls, ["password"])
        XCTAssertEqual(m.state, .unlocked)
        XCTAssertFalse(m.needsPassword)
    }

    func test_face_id_shortcut_then_fallback_to_the_password_field() async {
        let u = PasswordUnlocker()
        u.biometricShortcut = true
        u.failWith = AppPasswordError.required   // "Use App Password" tapped
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(u.systemCalls, 1)
        XCTAssertTrue(m.needsPassword)
        XCTAssertNil(m.errorMessage)
    }

    func test_messages_for_wrong_password_wait_and_changed_face_id() async {
        let u = PasswordUnlocker()
        let m = model(u)
        u.failWith = AppPasswordError.wrongPassword
        await m.unlock(password: "nope")
        XCTAssertEqual(m.errorMessage, AppLockModel.wrongPasswordMessage)
        u.failWith = AppPasswordError.wait(seconds: 30)
        await m.unlock(password: "nope")
        XCTAssertEqual(m.errorMessage, "Too many wrong tries. Try again in 30 seconds.")
        u.failWith = AppPasswordError.biometricChanged
        await m.unlock(password: "nope")
        XCTAssertEqual(m.errorMessage, AppLockModel.biometricChangedMessage)
        // Review L1: a shortcut item that is simply missing is not "Face ID changed".
        u.failWith = AppPasswordError.biometricKeyMissing
        await m.unlock(password: "nope")
        XCTAssertEqual(m.errorMessage, AppLockModel.biometricKeyMissingMessage)
        XCTAssertNotEqual(m.errorMessage, AppLockModel.biometricChangedMessage)
        XCTAssertTrue(m.needsPassword)
        XCTAssertFalse(m.offersStartFresh)
        u.failWith = nil
        await m.recover(phrase: "words", newPassword: "new password here")
        XCTAssertEqual(m.state, .unlocked)
    }

    /// Review L3: Reveal, Export, Share and Sync say why the owner check could not run; a cancel says nothing.
    func test_owner_check_says_why_it_cannot_run() {
        XCTAssertNil(AppPasswordGate.ownerCheckMessage(LAError(.userCancel)))
        XCTAssertNil(AppPasswordGate.ownerCheckMessage(LAError(.systemCancel)))
        XCTAssertEqual(AppPasswordGate.ownerCheckMessage(LAError(.biometryLockout)), AppLockModel.biometryLockoutMessage)
        XCTAssertEqual(AppPasswordGate.ownerCheckMessage(LAError(.passcodeNotSet)),
                       "Set a device passcode in Settings to use LocalGateKeys.")
        XCTAssertEqual(AppPasswordGate.ownerCheckMessage(LAError(.authenticationFailed)), AppPasswordGate.ownerCheckFailedText)
        XCTAssertEqual(AppPasswordGate.ownerCheckMessage(nil), AppPasswordGate.ownerCheckFailedText)
    }

    func test_password_off_keeps_today_s_unlock() async {
        let u = PasswordUnlocker()
        u.passwordOn = false
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(u.systemCalls, 1)
        XCTAssertFalse(m.needsPassword)
        XCTAssertEqual(m.state, .unlocked)
    }

    // Finding 3: a turn-on over an existing file (a half-done one) is refused, so the phrase is never replaced.
    func test_turning_on_again_is_refused_while_the_file_exists() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("apl-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent(AppPasswordStore.fileName)
        try Data("{}".utf8).write(to: url)
        let store = AppPasswordStore(url: url, biometric: PhoneBiometricKeyStore(accessGroup: nil),
                                     defaults: scratchDefaults("apl"))
        let kc = InMemoryKeychainVault()
        try kc.write(.localKey, [UInt8](repeating: 1, count: 32))
        let controller = AppPasswordController(store: store, keychain: kc)
        let file = try MasterKeyFile.seal(localKey: [UInt8](repeating: 1, count: 32), password: "river otter lantern 42",
                                          params: MasterKeyFile.KDFParams(timeCost: 1, memoryKiB: 8 * 1024, parallelism: 1),
                                          random: SystemRandomSource())
        do {
            try await controller.commit(file, password: "river otter lantern 42", phrase: "unused", biometric: false)
            XCTFail("a second setup must be refused")
        } catch {
            XCTAssertEqual(error as? AppPasswordError, .alreadyOn)
        }
        XCTAssertEqual(try Data(contentsOf: url), Data("{}".utf8), "the file is untouched")
        XCTAssertEqual(try kc.read(.localKey), [UInt8](repeating: 1, count: 32), "the Keychain is untouched")
        XCTAssertEqual(AppLockModel.message(for: AppPasswordError.alreadyOn), "The master password is already set.")
    }

    // MARK: UX 2026-11: the one-time "Create your master password" screen

    func test_unlocking_the_old_way_without_a_master_password_asks_for_one() async {
        let u = PasswordUnlocker()
        u.passwordOn = false
        u.canSetPassword = true
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(u.systemCalls, 1, "the old unlock still opens the vault")
        XCTAssertEqual(m.state, .unlocked)
        XCTAssertTrue(m.needsMasterPassword)
        XCTAssertFalse(m.settledUnlocked, "nothing is handed to the vault screens meanwhile")
        // Locked (or killed) before it was set: the next unlock opens the old way and asks again.
        m.lock()
        XCTAssertFalse(m.needsMasterPassword)
        await m.unlock()
        XCTAssertEqual(u.systemCalls, 2)
        XCTAssertTrue(m.needsMasterPassword)
    }

    func test_an_existing_app_password_never_sees_the_screen_and_keeps_its_shortcut() async {
        let u = PasswordUnlocker()
        u.canSetPassword = true
        u.biometricShortcut = true
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(m.state, .unlocked)
        XCTAssertFalse(m.needsMasterPassword)
        // `Unlocking.biometricShortcut` is get-only, so the model cannot write it; what can regress is the model
        // reporting it (the unlock screen's Face ID button reads `AppLockModel.biometricShortcut`).
        XCTAssertTrue(m.biometricShortcut, "the existing shortcut is still offered")
        let off = PasswordUnlocker()
        off.canSetPassword = true
        let m2 = model(off)
        await m2.unlock(password: "secret words")
        XCTAssertFalse(m2.needsMasterPassword)
        XCTAssertFalse(m2.biometricShortcut, "setting a master password does not offer a shortcut that is not set up")
    }

    func test_no_screen_without_the_store() async {
        let u = PasswordUnlocker()
        u.passwordOn = false
        let m = model(u)
        await m.unlock()
        XCTAssertEqual(m.state, .unlocked)
        XCTAssertFalse(m.needsMasterPassword, "unsigned builds: nowhere to keep one, the vault opens as before")
    }

    func test_master_password_created_locks_and_says_so() async {
        let u = PasswordUnlocker()
        u.passwordOn = false
        u.canSetPassword = true
        let m = model(u)
        await m.unlock()
        XCTAssertTrue(m.needsMasterPassword)
        u.passwordOn = true
        u.biometricShortcut = true
        m.masterPasswordCreated()
        XCTAssertEqual(m.state, .locked)
        XCTAssertFalse(m.needsMasterPassword)
        XCTAssertTrue(m.needsPassword, "the password field shows")
        XCTAssertEqual(m.unlockNotice, AppLockModel.masterPasswordSetBiometricNotice)
        u.biometricShortcut = false
        await m.unlock(password: "secret words")
        m.masterPasswordCreated()
        XCTAssertEqual(m.unlockNotice, AppLockModel.masterPasswordSetNotice)
    }

    func test_damaged_file_message_does_not_send_the_user_to_the_phrase() {
        let m = AppLockModel.message(for: AppPasswordError.corrupt) ?? ""
        XCTAssertFalse(m.contains("Use your recovery phrase"))
        XCTAssertTrue(m.contains("Start fresh"))
    }

    func test_setup_rules() {
        XCTAssertNotNil(AppPasswordRules.problem("short", confirm: "short"))
        XCTAssertNotNil(AppPasswordRules.problem("passwordpassword", confirm: "passwordpassword"))
        XCTAssertNotNil(AppPasswordRules.problem("correct horse battery staple 9", confirm: "different"))
        XCTAssertNil(AppPasswordRules.problem("correct horse battery staple 9", confirm: "correct horse battery staple 9"))
        let positions = AppPasswordRules.confirmPositions(random: SystemRandomSource())
        XCTAssertEqual(positions.count, 3); XCTAssertEqual(Set(positions).count, 3)
        let phrase = (0..<24).map { "w\($0)" }.joined(separator: " ")
        XCTAssertTrue(AppPasswordRules.confirms(phrase: phrase, positions: [0, 5, 23], typed: ["w0", " W5 ", "w23"]))
        XCTAssertFalse(AppPasswordRules.confirms(phrase: phrase, positions: [0, 5, 23], typed: ["w0", "w6", "w23"]))
    }

    // MARK: Recovery words kept for Settings (owner 2026-11-27; mirrors android AppPasswordTest "Recovery words kept")

    final class NoBiometric: AppPasswordBiometricStore, @unchecked Sendable {
        func store(_ key: [UInt8]) throws {}
        func load(context: LAContext) throws -> [UInt8] { throw AppPasswordError.biometricKeyMissing }
        func remove() throws {}
        var exists: Bool { false }
    }

    final class MemoryJournal: AppPasswordReprotectJournal, @unchecked Sendable {
        var items: [VaultSlot: [UInt8]] = [:]
        var pending = false
        func save(_ slot: VaultSlot, _ bytes: [UInt8]) throws { items[slot] = bytes }
        func load(_ slot: VaultSlot) throws -> [UInt8]? { items[slot] }
        func remove(_ slot: VaultSlot) throws { items[slot] = nil }
        func isPending() throws -> Bool { pending }
        func setPending(_ on: Bool) throws { pending = on }
    }

    private let wordsKey = [UInt8](repeating: 1, count: 32)
    private let wordsPassword = "river otter lantern 42"

    /// A master password set up the way `commit` does it (the checked file, then the kept words), with cheap Argon2
    /// and no Keychain beyond an in-memory one.
    private func wordsSetup(secondSession: Bool = false) async throws -> (AppPasswordController, AppPasswordStore, String) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("rw-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let store = AppPasswordStore(url: dir.appendingPathComponent(AppPasswordStore.fileName), biometric: NoBiometric(),
                                     defaults: scratchDefaults("rw"),
                                     params: MasterKeyFile.KDFParams(timeCost: 1, memoryKiB: 8 * 1024, parallelism: 1))
        let kc = InMemoryKeychainVault()
        try kc.write(.localKey, wordsKey)
        let journal = MemoryJournal()
        let setup = AppPasswordController(store: store, keychain: kc, journal: journal, duress: nil)
        let prepared = try await setup.prepare(password: wordsPassword)
        try AppPasswordController.goLive(store: store, file: prepared.file, localKey: wordsKey, password: wordsPassword,
                                         phrase: prepared.phrase, journal: journal)
        let controller = AppPasswordController(store: store, keychain: kc, journal: journal,
                                               secondSession: secondSession, duress: nil)
        return (controller, store, prepared.phrase)
    }

    private func thrown(_ body: () async throws -> Any?) async -> (any Error)? {
        do { _ = try await body(); return nil } catch { return error }
    }

    func test_the_words_from_setup_are_kept_sealed_and_shown_only_after_the_password() async throws {
        let (controller, store, phrase) = try await wordsSetup()
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.wordsURL.path))
        let bytes = try Data(contentsOf: store.wordsURL)
        XCTAssertNil(bytes.range(of: Data((String(phrase.split(separator: " ")[0]) + " ").utf8)), "not stored in the clear")
        let wrong = await thrown { try await controller.words(current: "wrong") }
        XCTAssertEqual(wrong as? AppPasswordError, .wrongPassword)
        XCTAssertEqual(store.failureCount, 1, "a counted try")
        let shown = try await controller.words(current: wordsPassword)
        XCTAssertEqual(shown, phrase)
        XCTAssertEqual(store.failureCount, 0)
        // Another key (another device or vault) cannot open the file.
        XCTAssertNil(store.readWords(localKey: [UInt8](repeating: 7, count: 32)))
    }

    func test_no_kept_words_gives_nil_and_new_words_replace_the_old_phrase() async throws {
        let (controller, store, old) = try await wordsSetup()
        try FileManager.default.removeItem(at: store.wordsURL)   // a setup from before the words were kept
        let none = try await controller.words(current: wordsPassword)
        XCTAssertNil(none)
        let wrong = await thrown { try await controller.newWords(current: "wrong") }
        XCTAssertEqual(wrong as? AppPasswordError, .wrongPassword)
        let fresh = try await controller.newWords(current: wordsPassword)
        XCTAssertNotEqual(fresh, old)
        let kept = try await controller.words(current: wordsPassword)
        XCTAssertEqual(kept, fresh)
        XCTAssertThrowsError(try store.open(phrase: old)) { XCTAssertEqual($0 as? AppPasswordError, .wrongPhrase) }
        XCTAssertEqual(try store.open(password: wordsPassword), wordsKey, "the password still opens")
        XCTAssertEqual(try store.open(phrase: fresh), wordsKey)
    }

    func test_changing_the_password_makes_new_words() async throws {
        let (controller, store, old) = try await wordsSetup()
        try await controller.change(current: wordsPassword, new: "new password 123 heron")
        let fresh = try await controller.words(current: "new password 123 heron")
        XCTAssertNotNil(fresh)
        XCTAssertNotEqual(fresh, old)
        XCTAssertThrowsError(try store.open(phrase: old)) { XCTAssertEqual($0 as? AppPasswordError, .wrongPhrase) }
        XCTAssertEqual(try store.open(phrase: fresh ?? ""), wordsKey)
        XCTAssertEqual(try store.open(password: "new password 123 heron"), wordsKey)
    }

    func test_stale_words_that_no_longer_open_the_file_are_not_shown() async throws {
        let (_, store, _) = try await wordsSetup()
        // An interrupted change: the file has a new phrase, the words file still the old one.
        try store.write(try store.readFile().withNewPhrase(localKey: wordsKey, random: SystemRandomSource()).file)
        XCTAssertNil(store.readWords(localKey: wordsKey))
    }

    func test_duress_session_refuses_the_words_and_erase_removes_them() async throws {
        let (controller, store, _) = try await wordsSetup(secondSession: true)
        let shown = await thrown { try await controller.words(current: wordsPassword) }
        XCTAssertEqual(shown as? DuressError, DuressError("unavailable"))
        let made = await thrown { try await controller.newWords(current: wordsPassword) }
        XCTAssertEqual(made as? DuressError, DuressError("unavailable"))
        XCTAssertEqual(store.failureCount, 0, "refused before any password check")
        XCTAssertTrue(store.removeAll())
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.wordsURL.path))
        XCTAssertFalse(store.isOn)
    }
}

private extension XCTestCase {
    /// A fresh UserDefaults suite whose plist is removed again when the test ends.
    func scratchDefaults(_ prefix: String) -> UserDefaults {
        let name = "\(prefix)-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults().removePersistentDomain(forName: name) }
        return UserDefaults(suiteName: name)!
    }
}
