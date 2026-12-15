import XCTest
import UIKit
import AppShared
@testable import LocalGateKeys

/// The phone's readers and editor with a sealed 2FA secret (2FA lock, spec 2026-12-02) while the codes are locked.
/// `TwoFactorLock.shared` is never unlocked in tests, so a sealed secret always reads as locked here.
@MainActor
final class TwoFactorLockAppTests: XCTestCase {
    static let keyID = "0123456789abcdef"

    /// The readers below use `TwoFactorLock.shared`; lock it first so no other test's unlock leaks in.
    override func setUp() async throws {
        try await super.setUp()
        TwoFactorLock.shared.lockNow()
    }
    static let tk = [UInt8](repeating: 7, count: 32)

    static var lock: TOTPLockRecord {
        TOTPLockRecord(keyID: keyID, salt: [UInt8](repeating: 1, count: 16), iterations: 1, memoryKiB: 8192,
                       parallelism: 1, wrapped: [UInt8](repeating: 2, count: 60))
    }

    static func sealedTOTP() throws -> [String: JSONValue] {
        let sealed = try TOTPLock.seal(secret: "JBSWY3DPEHPK3PXP", tk: tk, keyID: keyID, nonce: [UInt8](repeating: 3, count: 12))
        return ["sealed": .string(sealed), "lock": lock.json, "algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30)]
    }

    static func sealedLogin() throws -> JSONValue {
        guard case .object(var r) = webLogin else { throw CocoaError(.coderInvalidValue) }
        r["totp"] = .object(try sealedTOTP())
        return .object(r)
    }

    func storedTOTP(_ store: MemoryStore) -> JSONValue? {
        guard case .object(let w)? = store.snapshot.records.values.first, case .object(let r)? = w["record"] else { return nil }
        return r["totp"]
    }

    func editor(_ store: MemoryStore, item: VaultItem) -> EditorModel {
        EditorModel(store: store, pro: ProModel(purchases: FakePurchases(), licenseKeys: [:], purchased: true), editing: item,
                    kind: .web, clock: TestClock(1_800_000_000), random: CountingRandom(), background: FakeBackgroundTasks())
    }

    func test_vault_item_has_totp_for_a_sealed_secret_but_no_plain_secret() throws {
        let item = VaultItem.items(from: snapshot([try Self.sealedLogin()]))[0]
        XCTAssertTrue(item.hasTOTP)
        XCTAssertNil(item.totpSecret)
        XCTAssertTrue(TwoFactorLock.shared.isLocked(item.totp))
        XCTAssertThrowsError(try TwoFactorLock.shared.secret(of: item.totp))
    }

    func test_detail_shows_locked_and_never_a_code_or_a_copy() throws {
        let item = VaultItem.items(from: snapshot([try Self.sealedLogin()]))[0]
        let pb = FakePasteboard()
        let m = ItemDetailModel(item: item, clipboard: SecretClipboard(pasteboard: pb, clock: TestClock(0)), clock: TestClock(1_800_000_000))
        XCTAssertTrue(m.totpLocked)
        XCTAssertNil(m.totp)
        XCTAssertFalse(m.copyTOTP())
        XCTAssertTrue(pb.items.isEmpty)
        // A plain secret is unaffected.
        let plain = ItemDetailModel(item: VaultItem.items(from: snapshot([webLogin]))[0],
                                    clipboard: SecretClipboard(pasteboard: FakePasteboard(), clock: TestClock(0)), clock: TestClock(1_800_000_000))
        XCTAssertFalse(plain.totpLocked)
        XCTAssertNotNil(plain.totp)
    }

    func test_editor_field_rules_keep_a_sealed_dict_unless_removed() throws {
        let sealed = JSONValue.object(try Self.sealedTOTP())
        XCTAssertEqual(try EditorModel.totp("", current: sealed), sealed)
        XCTAssertNil(try EditorModel.totp("", current: sealed, removeSealed: true))
        // A typed secret replaces it (the save seals it again while the lock is on).
        XCTAssertEqual(try EditorModel.totp("KRSXG5CTMVRXEZLU", current: sealed)?.objectValue?["secret"], .string("KRSXG5CTMVRXEZLU"))
    }

    func test_editor_keeps_the_sealed_secret_through_other_edits_and_remove_drops_it() throws {
        let store = MemoryStore(snapshot([try Self.sealedLogin()]))
        let sealed = storedTOTP(store)
        XCTAssertNotNil(sealed)
        let e = editor(store, item: VaultItem.items(from: store.snapshot)[0])
        XCTAssertTrue(e.hasSealedTOTP)
        e.set("label", "Renamed")
        XCTAssertEqual(e.save(), .saved, e.error ?? "")
        XCTAssertEqual(storedTOTP(store), sealed)
        let remove = editor(store, item: VaultItem.items(from: store.snapshot)[0])
        remove.removeSealedTOTP()
        XCTAssertFalse(remove.hasSealedTOTP)
        XCTAssertEqual(remove.save(), .saved, remove.error ?? "")
        XCTAssertNil(storedTOTP(store))
    }

    func test_editor_asks_for_the_2fa_password_for_a_new_secret_while_locked() throws {
        let store = MemoryStore(snapshot([try Self.sealedLogin(), {
            guard case .object(var r) = webLogin else { return webLogin }
            r["id"] = .string("w2"); r["totp"] = nil
            return .object(r)
        }()]))
        guard let other = VaultItem.items(from: store.snapshot).first(where: { $0.id == "w2" }) else { return XCTFail("no w2") }
        let e = editor(store, item: other)
        e.set("totp", "KRSXG5CTMVRXEZLU")
        XCTAssertEqual(e.save(), .invalid)
        XCTAssertTrue(e.needsTOTPUnlock)
        XCTAssertEqual(e.error, TwoFactorLock.lockedMessage)
    }

    func test_export_leaves_a_locked_secret_sealed() throws {
        let sealed = JSONValue.object(try Self.sealedTOTP())
        XCTAssertEqual(VaultExporter.openedTOTP(sealed, keys: nil), sealed)
        let keys = TOTPLockKeys(tk: Self.tk, keyID: Self.keyID, password: [])
        XCTAssertEqual(VaultExporter.openedTOTP(sealed, keys: keys)?.objectValue?["secret"], .string("JBSWY3DPEHPK3PXP"))
        XCTAssertNil(VaultExporter.openedTOTP(sealed, keys: keys)?.objectValue?["sealed"])
        let plain = webLogin.objectValue?["totp"]
        XCTAssertEqual(VaultExporter.openedTOTP(plain, keys: nil), plain)
    }

    func test_new_failure_and_shared_texts_are_not_empty() {
        XCTAssertFalse(TwoFactorLockFailure.sameAsUnlockPassword.message.isEmpty)
        XCTAssertTrue(TwoFactorLockText.sharedPlain(2).contains("2"))
        XCTAssertNil(TwoFactorLock.appPasswordCheck(nil))
    }

    func test_status_counts_shared_plain_secrets_apart_from_an_empty_store() {
        let input = TwoFactorLock.statusInput(StoreSnapshot())
        XCTAssertEqual(input.sharedPlain, 0)
        XCTAssertTrue(input.live.isEmpty)
        XCTAssertTrue(TwoFactorLock.unlockLocks(nil).isEmpty)
        XCTAssertFalse(TwoFactorLockText.keptLocked(3).isEmpty)
    }

    func test_unlock_tries_the_current_lock_only() {
        let state = TOTPLock.status(live: [], pref: Self.lock)
        XCTAssertEqual(TwoFactorLock.unlockLocks(state), [Self.lock])
    }

    // MARK: round 3: recovery code (contract 7) and share locks (contract 8)

    static let recoveryCode = "ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2"

    /// A login sealed under `Self.lock` with a recovery pair for `recoveryCode` (the lock's cheap t/m/p).
    static func recoverableStore() throws -> MemoryStore {
        let lock = try TOTPLock.addingRecovery(to: Self.lock, tk: tk, code: recoveryCode,
                                               rsalt: [UInt8](repeating: 4, count: 16), nonce: [UInt8](repeating: 5, count: 12))
        var t = try sealedTOTP()
        t["lock"] = lock.json
        guard case .object(var r) = webLogin else { throw CocoaError(.coderInvalidValue) }
        r["totp"] = .object(t)
        return MemoryStore(snapshot([.object(r)]))
    }

    func freshLock() -> TwoFactorLock {
        let defaults = scratchDefaults("TwoFactorLockAppTests")
        return TwoFactorLock(defaults: defaults)
    }

    func failure(_ body: () async throws -> Void) async -> TwoFactorLockFailure? {
        do { try await body(); return nil } catch { return TwoFactorLockFailure.from(error) }
    }

    func test_recovery_failures_map_and_have_texts() {
        XCTAssertEqual(TwoFactorLockFailure.from(TOTPLockError.recoveryFormat), .recoveryFormat)
        XCTAssertEqual(TwoFactorLockFailure.from(TOTPLockError.noRecovery), .noRecovery)
        for f in [TwoFactorLockFailure.recoveryFormat, .noRecovery, .wrongRecoveryCode] { XCTAssertFalse(f.message.isEmpty) }
        XCTAssertTrue(TwoFactorLockText.promptTitle(collection: "Team").contains("Team"))
        XCTAssertFalse(TwoFactorLockText.shareEnableWarning.isEmpty)
    }

    func test_malformed_recovery_codes_are_refused_and_never_counted() async throws {
        let store = try Self.recoverableStore()
        let lock = freshLock()
        for _ in 0..<8 {
            let f = await failure { try await lock.recover(code: "ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ1", new: "new-password-1",
                                                           confirmation: "new-password-1", store: store) }
            XCTAssertEqual(f, .recoveryFormat)
        }
        XCTAssertNil(lock.throttleRemaining())
    }

    func test_wrong_recovery_codes_count_in_the_throttle() async throws {
        let store = try Self.recoverableStore()
        let lock = freshLock()
        for _ in 0..<5 {
            let f = await failure { try await lock.recover(code: "ZZZZZ-FGHJK-LMNPQ-RSTUV-WXYZ2", new: "new-password-1",
                                                           confirmation: "new-password-1", store: store) }
            XCTAssertEqual(f, .wrongRecoveryCode)
        }
        XCTAssertNotNil(lock.throttleRemaining())
        let f = await failure { try await lock.recover(code: Self.recoveryCode, new: "new-password-1",
                                                       confirmation: "new-password-1", store: store) }
        if case .wait? = f {} else { XCTFail("expected a wait, got \(String(describing: f))") }
    }

    func test_recover_sets_a_new_password_keeps_the_pair_and_unlocks() async throws {
        let store = try Self.recoverableStore()
        let lock = freshLock()
        defer { lock.lockNow() }
        try await lock.recover(code: Self.recoveryCode.lowercased(), new: "new-password-1",
                               confirmation: "new-password-1", store: store)
        XCTAssertTrue(lock.isUnlocked(keyID: Self.keyID))
        guard case .object(let t)? = storedTOTP(store), let stored = TOTPLock.lockOf(t) else { return XCTFail("no lock") }
        XCTAssertEqual(stored.keyID, Self.keyID)
        XCTAssertTrue(stored.hasRecovery)
        XCTAssertNotEqual(stored.wrapped, Self.lock.wrapped)
        XCTAssertEqual(try lock.secret(of: t), "JBSWY3DPEHPK3PXP")
        // The new password opens it; the old record is gone.
        XCTAssertNoThrow(try TOTPLock.open(stored, password: "new-password-1").wipe())
    }

    func test_a_lock_without_a_pair_has_no_recovery() async throws {
        let store = MemoryStore(snapshot([try Self.sealedLogin()]))
        let f = await failure { try await self.freshLock().recover(code: Self.recoveryCode, new: "new-password-1",
                                                                   confirmation: "new-password-1", store: store) }
        XCTAssertEqual(f, .noRecovery)
    }

    func test_share_scope_without_a_lock_is_off_and_keys_lock_one_by_one() {
        let g = TOTPGovernance()
        XCTAssertFalse(TwoFactorLock.status(g, scope: .share("c")).enabled)
        XCTAssertEqual(TwoFactorLock.scope(ofKeyID: Self.keyID, in: g), .personal)
        XCTAssertEqual(TwoFactorLock.scope(of: .share("c")), .share("c"))
        XCTAssertEqual(TwoFactorLock.scope(of: .sharedPlain), .personal)
        let lock = freshLock()
        XCTAssertFalse(lock.isUnlocked)
        lock.lock(keyID: Self.keyID)   // nothing unlocked: no-op
        XCTAssertNil(lock.expiresAt(keyID: Self.keyID))
    }

    // MARK: round 4

    func test_wrong_tries_are_counted_per_key_id() async throws {
        let store = try Self.recoverableStore()
        let lock = freshLock()
        for _ in 0..<5 {
            _ = await failure { try await lock.recover(code: "ZZZZZ-FGHJK-LMNPQ-RSTUV-WXYZ2", new: "new-password-1",
                                                       confirmation: "new-password-1", store: store) }
        }
        XCTAssertNotNil(lock.throttleRemaining(keyID: Self.keyID))
        XCTAssertNil(lock.throttleRemaining(keyID: "fedcba9876543210"))
        // A typed code with a tab and a no-break space is the same code (contract 7), and the wait still applies.
        let f = await failure { try await lock.recover(code: "abcde\tfghjk\u{A0}lmnpq - rstuv-wxyz2", new: "new-password-1",
                                                       confirmation: "new-password-1", store: store) }
        if case .wait? = f {} else { XCTFail("expected a wait, got \(String(describing: f))") }
    }

    // MARK: wrong-try counts across a restart (owner decision D7)

    func test_wrong_tries_and_the_wait_survive_a_restart() async throws {
        let store = try Self.recoverableStore()
        let keychain = TwoFactorThrottleKeychain()
        let before = freshLock()
        before.throttleStore = TOTPThrottleStore(keychain: keychain)
        for _ in 0..<5 {
            let f = await failure { try await before.recover(code: "ZZZZZ-FGHJK-LMNPQ-RSTUV-WXYZ2", new: "new-password-1",
                                                             confirmation: "new-password-1", store: store) }
            XCTAssertEqual(f, .wrongRecoveryCode)
        }
        // A new process reads the same Keychain: the count and the wait are still there.
        let after = freshLock()
        after.throttleStore = TOTPThrottleStore(keychain: keychain)
        XCTAssertEqual(after.throttleFailures(keyID: Self.keyID), 5)
        XCTAssertNotNil(after.throttleRemaining(keyID: Self.keyID))
        let f = await failure { try await after.recover(code: Self.recoveryCode, new: "new-password-1",
                                                        confirmation: "new-password-1", store: store) }
        if case .wait? = f {} else { XCTFail("expected a wait, got \(String(describing: f))") }
    }

    func test_a_success_deletes_the_saved_count() async throws {
        let store = try Self.recoverableStore()
        let keychain = TwoFactorThrottleKeychain()
        let lock = freshLock()
        defer { lock.lockNow() }
        lock.throttleStore = TOTPThrottleStore(keychain: keychain)
        for _ in 0..<4 {
            _ = await failure { try await lock.recover(code: "ZZZZZ-FGHJK-LMNPQ-RSTUV-WXYZ2", new: "new-password-1",
                                                       confirmation: "new-password-1", store: store) }
        }
        XCTAssertEqual(keychain.count, 1)
        try await lock.recover(code: Self.recoveryCode, new: "new-password-1", confirmation: "new-password-1", store: store)
        XCTAssertEqual(keychain.count, 0)
        let after = freshLock()
        after.throttleStore = TOTPThrottleStore(keychain: keychain)
        XCTAssertEqual(after.throttleFailures(keyID: Self.keyID), 0)
    }

    func test_only_the_apps_lock_keeps_its_counts_in_the_keychain() {
        XCTAssertNotNil(TwoFactorLock.shared.throttleStore)
        XCTAssertNil(freshLock().throttleStore)
    }

    func test_share_lock_actions_need_the_owner() async throws {
        let store = try Self.recoverableStore()
        let lock = freshLock()
        let scope = TwoFactorScope.share("11111111-2222-4333-8444-555555555555")
        let enable = await failure { _ = try await lock.enable(password: "new-password-1", confirmation: "new-password-1",
                                                               unlockSeconds: 300, store: store, scope: scope) }
        XCTAssertEqual(enable, .notOwner)
        let disable = await failure { _ = try await lock.disable(password: "x-password", store: store, scope: scope) }
        XCTAssertEqual(disable, .notOwner)
        let change = await failure { try await lock.changePassword(old: "x-password", new: "new-password-1",
                                                                   confirmation: "new-password-1", store: store, scope: scope) }
        XCTAssertEqual(change, .notOwner)
        let recover = await failure { try await lock.recover(code: Self.recoveryCode, new: "new-password-1",
                                                             confirmation: "new-password-1", store: store, scope: scope) }
        XCTAssertEqual(recover, .notOwner)
        let newCode = await failure { _ = try await lock.newRecoveryCode(store: store, scope: scope) }
        XCTAssertEqual(newCode, .notOwner)
        // Nothing was changed.
        XCTAssertEqual(store.snapshot, try Self.recoverableStore().snapshot)
    }

    func test_share_multi_refusal_has_its_own_reason_and_text() throws {
        XCTAssertEqual(ShareSync.reason(TOTPLockError.shareMulti), "totp-share-multi")
        XCTAssertEqual(TwoFactorLockFailure.from(TOTPLockError.shareMulti), .shareMulti)
        for f in [TwoFactorLockFailure.shareMulti, .notOwner] { XCTAssertFalse(f.message.isEmpty) }
        XCTAssertEqual(CollectionShareModel.reasonText("totp-share-multi"), TwoFactorLockFailure.shareMulti.message)
        XCTAssertEqual(CollectionShareModel.reasonText("totp-locked"), TwoFactorLock.unlockFirstMessage)
        XCTAssertEqual(EditorModel.collectionText(for: TOTPLockError.shareMulti), TwoFactorLockFailure.shareMulti.message)
        // No share lock anywhere: the share start's re-store and the local stop change nothing.
        let snap = snapshot([webLogin])
        XCTAssertEqual(try freshLock().shareStarter()(snap, snap, "c"), snap.records)
        XCTAssertTrue(try freshLock().restoreLocalAfterStop("c", store: MemoryStore(snap)).isEmpty)
    }

    func test_a_share_undone_at_once_puts_the_original_sealed_records_back() throws {
        let sealed = JSONValue.object(["totp": .object(["sealed": .string("lgk-totp-1.0123456789abcdef.AAAA")])])
        let plain = JSONValue.object(["totp": .object(["secret": .string("JBSWY3DPEHPK3PXP")])])
        let other = JSONValue.object(["title": .string("note")])
        let replaced = ShareSync.StartReplaced()
        XCTAssertNil(replaced.undo)
        // The share start re-stored "a" plain and left "b" alone.
        replaced.note(before: ["a": sealed, "b": other], after: ["a": plain, "b": other])
        XCTAssertEqual(replaced.originals, ["a": sealed])
        let undo = try XCTUnwrap(replaced.undo)
        let still = StoreSnapshot(records: ["a": plain, "b": other])
        XCTAssertEqual(try undo(still, still, "c"), ["a": sealed, "b": other])
        // A record changed since the start (or gone) is left as it is.
        let edited = JSONValue.object(["totp": .object(["secret": .string("GEZDGNBVGY3TQOJQ")])])
        let changed = StoreSnapshot(records: ["a": edited, "b": other])
        XCTAssertEqual(try undo(changed, changed, "c"), ["a": edited, "b": other])
        let gone = StoreSnapshot(records: ["b": other])
        XCTAssertEqual(try undo(gone, gone, "c"), ["b": other])
    }

    // MARK: round 5

    func test_the_right_password_to_change_or_turn_off_resets_the_wait() async throws {
        // N10: any successful check of the key's password resets its counter (unlock, turn off, change).
        let store = try Self.recoverableStore()
        let lock = freshLock()
        try await lock.recover(code: Self.recoveryCode, new: "new-password-1", confirmation: "new-password-1", store: store)
        for _ in 0..<4 { _ = await failure { _ = try await lock.disable(password: "wrong-password", store: store) } }
        try await lock.changePassword(old: "new-password-1", new: "new-password-2", confirmation: "new-password-2",
                                      store: store)
        // Eight wrong tries would wait; the change in between started the count again.
        for _ in 0..<4 { _ = await failure { _ = try await lock.disable(password: "wrong-password", store: store) } }
        XCTAssertNil(lock.throttleRemaining())
        _ = try await lock.disable(password: "new-password-2", store: store)
        XCTAssertNil(lock.throttleRemaining())
    }

    func test_a_share_pref_of_a_collection_no_longer_shared_is_dropped_when_read() throws {
        // N9: a stale share pref goes as soon as a status reads it.
        let lock = freshLock()
        let cid = "11111111-2222-4333-8444-555555555555"
        try lock.prefs.saveShareLock(Self.lock, for: cid)
        XCTAssertFalse(lock.status(snapshot([webLogin]), scope: .share(cid)).enabled)
        XCTAssertTrue(lock.prefs.loadShareLocks().isEmpty)
    }

    func test_a_member_leave_never_fails_for_2fa_reasons() throws {
        // N5: no share lock and no keys: the member's re-store changes nothing and never throws; nothing to warn about.
        let snap = snapshot([webLogin])
        XCTAssertEqual(try freshLock().leaveRestorer()(snap, snap, "c"), snap.records)
        XCTAssertEqual(freshLock().lockedOnLeave("c", store: MemoryStore(snap)), 0)
        XCTAssertTrue(try freshLock().restoreLocalAfterStop("c", store: MemoryStore(snap), member: true).isEmpty)
        XCTAssertTrue(TwoFactorLockText.leaveRemoves(2).contains("2"))
    }

    func test_settings_actions_while_locked_say_unlock_first_and_codes_show_in_groups() {
        XCTAssertEqual(TwoFactorLockFailure.locked.message, TwoFactorLock.unlockFirstMessage)
        XCTAssertFalse(TwoFactorLock.unlockFirstMessage.isEmpty)
        XCTAssertNotEqual(TwoFactorLock.unlockFirstMessage, TwoFactorLock.lockedMessage)
        XCTAssertEqual(TwoFactorRecoveryCodeSheet.display("RSPQ3-XCQLY-CC2RZ-PMPM4-6W3EA"), "RSPQ3 XCQLY CC2RZ PMPM4 6W3EA")
    }

    func test_stop_sharing_refused_while_locked_has_its_own_reason() throws {
        XCTAssertEqual(ShareSync.reason(TOTPLockError.locked), "totp-locked")
        XCTAssertNil(TwoFactorLock.lockAfterShareOff(TOTPGovernance(), collectionID: "c", itemID: "w1", records: [:]))
        // No share lock in the vault: the stop's re-store leaves the records as they are, even with every key locked.
        let snap = snapshot([webLogin])
        let restore = freshLock().stopRestorer()
        XCTAssertEqual(try restore(snap, snap, "c"), snap.records)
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

/// An in-memory Keychain for the 2FA lock's saved wrong-try counts.
final class TwoFactorThrottleKeychain: TOTPThrottleKeychain, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]

    var count: Int { lock.withLock { items.count } }

    func read(_ account: String) throws -> Data? { lock.withLock { items[account] } }
    func write(_ account: String, _ data: Data) throws { lock.withLock { items[account] = data } }
    func delete(_ account: String) throws { lock.withLock { items[account] = nil } }
}
