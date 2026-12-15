import XCTest
import AppShared
@testable import LocalGateKeys

@MainActor
final class FakeWatchLink: WatchSending {
    var isAvailable = true
    var sent: [WatchMessage] = []
    private var refreshHandler: (@MainActor () -> Void)?
    func send(_ message: WatchMessage) { sent.append(message) }
    func setRefreshHandler(_ handler: (@MainActor () -> Void)?) { refreshHandler = handler }
    func requestRefresh() { refreshHandler?() }
}

/// An in-memory Keychain for the pinned-code store (tests never touch the real Keychain or app group).
final class MemoryPinKeychain: KeychainAccess, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    func store(_ data: Data, key: String) throws { lock.withLock { items[key] = data } }
    func load(key: String) -> Data? { lock.withLock { items[key] } }
    func delete(key: String) { lock.withLock { _ = items.removeValue(forKey: key) } }
    var isEmpty: Bool { lock.withLock { items.isEmpty } }
}

/// UX workstream 12: pins, Pro, unpin and forget on the iPhone side.
@MainActor
final class WatchCodesModelTests: XCTestCase {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    func snapshot() -> StoreSnapshot {
        func login(_ id: String) -> JSONValue {
            Wrapper.make(ns: .entry, record: .object(["id": .string(id), "kind": .string("web"), "title": .string(id),
                                                      "totp": .object(["secret": .string(secret)])]))
        }
        return StoreSnapshot(records: ["a": login("a"), "b": login("b")], meta: [:], revision: 1)
    }

    let other = "JBSWY3DPEHPK3PXP"
    var suites: [String] = []
    /// Widget timeline reloads asked for by the model under test.
    var reloads = 0

    override func tearDown() async throws {
        for name in suites { UserDefaults().removePersistentDomain(forName: name) }
        suites = []
    }

    func suite(_ prefix: String) -> UserDefaults {
        let name = "\(prefix)-\(UUID().uuidString)"
        suites.append(name)
        return UserDefaults(suiteName: name)!
    }

    /// Logins by id: a TOTP secret, or nil for an item without 2FA.
    func vault(_ secrets: [String: String?], revision: Int64 = 1) -> StoreSnapshot {
        var records: [String: JSONValue] = [:]
        for (id, value) in secrets {
            var r: [String: JSONValue] = ["id": .string(id), "kind": .string("web"), "title": .string(id)]
            if let value { r["totp"] = .object(["secret": .string(value)]) }
            records[id] = Wrapper.make(ns: .entry, record: .object(r))
        }
        return StoreSnapshot(records: records, meta: [:], revision: revision)
    }

    func sealedVault(revision: Int64 = 2) throws -> StoreSnapshot {
        let totp = try TwoFactorLockAppTests.sealedTOTP()
        let record = Wrapper.make(ns: .entry, record: .object([
            "id": .string("a"), "kind": .string("web"), "title": .string("a"), "totp": .object(totp)
        ]))
        return StoreSnapshot(records: ["a": record], meta: [:], revision: revision)
    }

    func make(legacyPins: [String]? = nil, pinStore: PinnedCodeStore? = nil, keychain: MemoryPinKeychain? = nil,
              forgetOnLock: Bool = false) -> (WatchCodesModel, FakeWatchLink, PinnedCodeStore, MemoryPinKeychain) {
        let d = suite("watch")
        if let legacyPins { d.set(legacyPins, forKey: PinnedCodeStore.legacyPinsKey) }
        if forgetOnLock { d.set(true, forKey: WatchCodesModel.forgetOnLockKey) }
        let kc = keychain ?? MemoryPinKeychain()
        let store = pinStore ?? PinnedCodeStore(defaults: suite("pins"), keychain: kc)
        let link = FakeWatchLink()
        let model = WatchCodesModel(link: link, defaults: d, pinStore: store, reloadWidgets: { [weak self] in
            if let self { self.reloads += 1 }
        })
        return (model, link, store, kc)
    }

    let t59 = Date(timeIntervalSince1970: 59)

    func test_pin_sends_codes_and_unpin_removes_the_secret() {
        let (m, link, store, keychain) = make()
        XCTAssertEqual(m.toggle("a", snapshot: snapshot(), isPro: true), .pinned)
        XCTAssertEqual(m.toggle("b", snapshot: snapshot(), isPro: true), .pinned)
        guard case .replace(let two)? = link.sent.last else { return XCTFail() }
        XCTAssertEqual(two.map(\.id), ["a", "b"])
        XCTAssertEqual(m.toggle("a", snapshot: snapshot(), isPro: true), .unpinned)
        guard case .replace(let one)? = link.sent.last else { return XCTFail() }
        XCTAssertEqual(one.map(\.id), ["b"])
        XCTAssertEqual(store.codes(at: t59).map { $0.0.id }, ["b"], "the widgets lose the unpinned code too")
        XCTAssertEqual(m.toggle("b", snapshot: snapshot(), isPro: true), .unpinned)
        XCTAssertEqual(link.sent.last, .forget, "the last unpin leaves nothing on the watch")
        XCTAssertEqual(store.pinnedIDs, [])
        XCTAssertTrue(keychain.isEmpty, "no secret left for the widgets")
    }

    func test_free_plan_cannot_pin() {
        let (m, link, store, _) = make()
        XCTAssertEqual(m.toggle("a", snapshot: snapshot(), isPro: false), .needsPro)
        XCTAssertTrue(link.sent.isEmpty)
        XCTAssertTrue(m.pins.isEmpty)
        XCTAssertTrue(store.pinnedIDs.isEmpty)
    }

    func test_forget_on_lock_and_erase() {
        let (m, link, store, keychain) = make()
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.vaultLocked()
        XCTAssertEqual(link.sent.count, 1, "Forget on watch is off by default")
        XCTAssertEqual(store.codes(at: t59).count, 1, "the widgets keep the code with the setting off")
        m.forgetOnLock = true
        m.vaultLocked()
        XCTAssertEqual(link.sent.last, .forget)
        XCTAssertTrue(store.codes(at: t59).isEmpty, "Forget on lock empties the widgets' store")
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertEqual(store.pinnedIDs, ["a"], "the pin stays for the next unlock")
        m.vaultErased()
        XCTAssertTrue(m.pins.isEmpty)
        XCTAssertTrue(store.pinnedIDs.isEmpty)
        XCTAssertEqual(link.sent.last, .forget)
    }

    func test_unlock_republishes_the_current_codes_to_the_watch() {
        let (m, link, store, _) = make()
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.forgetOnLock = true
        m.vaultLocked()
        let sent = link.sent.count
        let vault = MemoryItemStore(snapshot())
        m.vaultUnlocked(store: vault, isPro: true)
        XCTAssertEqual(store.codes(at: t59).map { $0.code }, ["287082"])
        XCTAssertEqual(link.sent.count, sent + 1)
        guard case .replace(let codes)? = link.sent.last else { return XCTFail("unlock sends the complete allowed set") }
        XCTAssertEqual(codes.map(\.id), ["a"])
        let reloadsAfterUnlock = reloads
        m.refresh(snapshot: snapshot(), from: vault, isPro: true)
        XCTAssertEqual(reloads, reloadsAfterUnlock + 1, "same-revision travel refresh republishes widget state")
        XCTAssertEqual(link.sent.count, sent + 2, "same-revision refresh republishes the current watch set")
    }

    func test_launch_in_the_locked_state_forgets_with_the_setting_on() {
        let keychain = MemoryPinKeychain()
        let store = PinnedCodeStore(defaults: suite("pins"), keychain: keychain)
        store.pinnedIDs = ["a"]
        store.replace([WatchCode(id: "a", title: "a", secret: secret)])
        // The app was killed before it processed the lock; this launch starts locked (onChange initial: true).
        let (m, _, _, _) = make(pinStore: store, keychain: keychain, forgetOnLock: true)
        m.vaultLocked()
        XCTAssertTrue(store.codes(at: t59).isEmpty)
        XCTAssertTrue(keychain.isEmpty)
    }

    func test_background_expiry_hides_codes_when_the_vault_would_lock() {
        let (m, _, store, _) = make()
        m.vaultUnlocked(store: MemoryItemStore(snapshot()))
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.didEnterBackground(lockDeadline: 100)
        XCTAssertNil(store.expiresAt, "no expiry with Forget on lock off")
        m.forgetOnLock = true
        m.didEnterBackground(lockDeadline: 100)
        XCTAssertEqual(store.codes(at: t59).count, 1)
        XCTAssertTrue(store.codes(at: Date(timeIntervalSince1970: 100)).isEmpty, "suspended or killed: still hidden")
        m.foregroundedUnlocked()
        XCTAssertNil(store.expiresAt)
        m.didEnterBackground(lockDeadline: nil)
        XCTAssertTrue(store.codes(at: t59).isEmpty, "locked already")
        m.forgetOnLock = false
        XCTAssertNil(store.expiresAt)
    }

    func test_refresh_drops_deleted_and_removed_codes_and_rewrites_changed_ones() {
        let (m, _, store, keychain) = make()
        m.vaultUnlocked(store: MemoryItemStore(snapshot()))
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.toggle("b", snapshot: snapshot(), isPro: true)
        m.refresh(snapshot: vault(["b": other], revision: 2))   // a deleted, b's secret changed
        XCTAssertEqual(m.pins, ["b"])
        XCTAssertEqual(store.pinnedIDs, ["b"])
        XCTAssertEqual(store.codes(at: t59).map { $0.0.secret }, [other])
        m.refresh(snapshot: vault(["b": nil], revision: 3))     // b's 2FA removed
        XCTAssertTrue(m.pins.isEmpty)
        XCTAssertTrue(store.codes(at: t59).isEmpty)
        XCTAssertTrue(keychain.isEmpty)
    }

    func test_real_unlock_clears_watch_even_when_local_pins_are_empty() {
        let (m, link, _, _) = make()
        let source = MemoryItemStore(vault(["a": secret], revision: 1))
        m.vaultUnlocked(store: source, isPro: true)
        m.toggle("a", snapshot: vault(["a": secret], revision: 1), isPro: true)
        let beforeErase = link.sent.count
        m.refresh(snapshot: vault([:], revision: 2), from: source)
        XCTAssertTrue(m.pins.isEmpty, "the deleted item has already pruned the local pin")
        XCTAssertEqual(link.sent.last, .forget, "deleting the last pinned code revokes it")
        let afterPrune = link.sent.count
        XCTAssertGreaterThan(afterPrune, beforeErase)

        m.vaultErased()
        XCTAssertEqual(link.sent.count, afterPrune + 1, "real-vault erase sends forget even after pruning left no pins")
        XCTAssertEqual(link.sent.last, .forget)
    }

    func test_real_unlock_forgets_preexisting_watch_codes_when_local_pin_list_is_empty() {
        let (oldModel, link, pinStore, keychain) = make()
        oldModel.toggle("a", snapshot: snapshot(), isPro: true)
        guard case .replace(_)? = link.sent.last else { return XCTFail("setup leaves a code on the watch") }
        let sent = link.sent.count
        pinStore.pinnedIDs = [] // models a pin list already pruned by a prior version; the watch still has its copy
        let model = WatchCodesModel(link: link, defaults: suite("empty-pin-list"), pinStore: pinStore,
                                    reloadWidgets: { [weak self] in self?.reloads += 1 })
        model.vaultUnlocked(store: MemoryItemStore(vault([:], revision: 10)), isPro: true)
        XCTAssertEqual(link.sent.count, sent + 1)
        XCTAssertEqual(link.sent.last, .forget, "an empty real-vault unlock clears unknown stale watch contents")
        XCTAssertTrue(keychain.isEmpty, "an empty unlock also removes a stale phone widget secret")
    }

    func test_two_factor_refresh_never_exports_a_sealed_seed_and_ignores_stale_revision() throws {
        let (m, link, store, keychain) = make()
        let initial = vault(["a": secret], revision: 5)
        let source = MemoryItemStore(initial)
        m.vaultUnlocked(store: source, isPro: true)
        m.toggle("a", snapshot: initial, isPro: true)
        let sentBeforeSeal = link.sent.count

        let sealed = try sealedVault(revision: 6)
        m.twoFactorStateChanged(snapshot: sealed, from: source)
        XCTAssertEqual(m.pins, ["a"], "the sealed item remains a valid pin")
        XCTAssertEqual(link.sent.last, .forget, "the allowed set is empty while its seed is sealed")
        XCTAssertTrue(store.codes(at: t59).isEmpty)
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertEqual(link.sent.count, sentBeforeSeal + 1)

        m.twoFactorStateChanged(snapshot: vault([:], revision: 4), from: source)
        XCTAssertEqual(link.sent.count, sentBeforeSeal + 1, "a stale 2FA snapshot cannot revoke using old data")
        XCTAssertEqual(m.pins, ["a"])
        XCTAssertFalse(link.sent.contains { message in
            guard case .replace(let codes) = message else { return false }
            return codes.contains { $0.secret == "JBSWY3DPEHPK3PXP" }
        }, "a sealed seed is never exported to the watch")
    }

    func test_commits_from_a_superseded_vault_cannot_replace_current_watch_codes() {
        let (m, link, store, _) = make()
        let oldSnapshot = vault(["a": secret], revision: 5)
        let oldVault = MemoryItemStore(oldSnapshot)
        m.vaultUnlocked(store: oldVault, isPro: true)
        m.toggle("a", snapshot: oldSnapshot, isPro: true)

        let newSnapshot = vault(["a": other], revision: 6)
        let newVault = MemoryItemStore(newSnapshot)
        m.vaultUnlocked(store: newVault, isPro: true)
        m.refresh(snapshot: vault(["a": secret], revision: 99), from: oldVault)

        XCTAssertEqual(store.codes(at: t59).map { $0.0.secret }, [other])
        guard case .replace(let codes)? = link.sent.last else { return XCTFail("the new vault remains published") }
        XCTAssertEqual(codes.map(\.secret), [other])
    }

    func test_watch_storage_recovery_reloads_current_permissions_and_respects_lock_deadline() {
        let (m, link, _, _) = make()
        let currentVault = SwitchableItemStore(vault(["a": secret], revision: 1))
        m.vaultUnlocked(store: currentVault, isPro: true)
        m.toggle("a", snapshot: currentVault.snapshot, isPro: true)
        guard case .replace(let initial)? = link.sent.last else { return XCTFail("setup publishes the pin") }
        XCTAssertEqual(initial.map(\.secret), [secret])

        m.hidden = { _ in ["a"] }
        link.requestRefresh()
        XCTAssertEqual(link.sent.last, .forget, "recovery recomputes current visibility instead of replaying old codes")
        XCTAssertEqual(m.pins, ["a"], "hidden codes remain pinned for a later policy change")

        m.hidden = { _ in [] }
        currentVault.snapshot = vault(["a": other], revision: 2)
        link.requestRefresh()
        guard case .replace(let refreshed)? = link.sent.last else { return XCTFail("the live snapshot is republished") }
        XCTAssertEqual(refreshed.map(\.secret), [other], "recovery reads current vault contents")

        let sentBeforeExpiry = link.sent.count
        let readsBeforeExpiry = currentVault.loadCount
        m.didEnterBackground(lockDeadline: Int64(Date().addingTimeInterval(-1).timeIntervalSince1970))
        link.requestRefresh()
        XCTAssertEqual(link.sent.count, sentBeforeExpiry, "a request past the lock deadline sends no secret")
        XCTAssertEqual(currentVault.loadCount, readsBeforeExpiry, "expired refresh does not read the vault")
    }

    func test_refresh_ignores_older_snapshots_and_commits_after_the_lock() {
        let (m, _, store, _) = make()
        m.vaultUnlocked(store: MemoryItemStore(vault(["a": secret], revision: 5)))
        m.toggle("a", snapshot: vault(["a": secret], revision: 5), isPro: true)
        m.refresh(snapshot: vault([:], revision: 4))
        XCTAssertEqual(m.pins, ["a"], "an older snapshot arriving late is ignored")
        m.vaultLocked()
        m.refresh(snapshot: vault([:], revision: 6))
        XCTAssertEqual(m.pins, ["a"], "a commit finishing after the lock changes nothing")
        XCTAssertEqual(store.codes(at: t59).count, 1)
    }

    func test_unreadable_vault_at_unlock_leaves_no_secret() {
        let (m, _, store, keychain) = make()
        m.vaultUnlocked(store: MemoryItemStore(snapshot()))
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.vaultUnlocked(store: FailingItemStore())
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertEqual(store.pinnedIDs, ["a"])
    }

    func test_only_real_keychain_groups_are_used() {
        XCTAssertNil(AppGroup.usableGroup(nil))
        XCTAssertNil(AppGroup.usableGroup(""))
        XCTAssertNil(AppGroup.usableGroup(".app.localgatekeys.app.codes"), "unsigned: no team prefix")
        XCTAssertNil(AppGroup.usableGroup("$(AppIdentifierPrefix)app.localgatekeys.app.codes"))
        XCTAssertEqual(AppGroup.usableGroup("ABCDE12345.app.localgatekeys.app.codes"), "ABCDE12345.app.localgatekeys.app.codes")
    }

    func test_old_pin_list_moves_once() {
        let (m, _, store, _) = make(legacyPins: ["a", "b"])
        XCTAssertEqual(m.pins, ["a", "b"])
        XCTAssertEqual(store.pinnedIDs, ["a", "b"])
    }

    func test_every_change_to_the_widgets_store_reloads_the_widgets() {
        let (m, _, _, _) = make(forgetOnLock: true)
        XCTAssertEqual(reloads, 0)
        m.vaultUnlocked(store: MemoryItemStore(snapshot()))
        XCTAssertEqual(reloads, 1, "unlock")
        m.toggle("a", snapshot: snapshot(), isPro: true)
        XCTAssertEqual(reloads, 2, "pin")
        m.toggle("a", snapshot: snapshot(), isPro: true)
        XCTAssertEqual(reloads, 3, "unpin: the widget shows the empty state")
        m.refresh(snapshot: vault(["a": secret], revision: 2))
        XCTAssertEqual(reloads, 4, "commit or sync refreshes the widget store")
        m.didEnterBackground(lockDeadline: 100)
        XCTAssertEqual(reloads, 5, "auto-lock deadline")
        m.foregroundedUnlocked()
        XCTAssertEqual(reloads, 6)
        m.vaultLocked()
        XCTAssertEqual(reloads, 7, "forget on lock")
        m.vaultErased()
        XCTAssertEqual(reloads, 8, "erase")
        m.forgetOnLock = false
        XCTAssertEqual(reloads, 9, "the expiry is cleared")
        m.vaultUnlocked(store: FailingItemStore())
        XCTAssertEqual(reloads, 10, "unreadable vault: the secrets are gone")
    }

    /// Scan 2026-11-12 APL-I1: a duress unlock empties the watch even with "Forget on watch" off; the next real
    /// unlock sends the real pins again, and no flag about the duress unlock is stored.
    func test_duress_unlock_empties_the_watch_and_the_real_unlock_restores_it() {
        let (m, link, store, _) = make()
        m.vaultUnlocked(store: MemoryItemStore(snapshot()), isPro: true)
        m.toggle("a", snapshot: snapshot(), isPro: true)
        m.vaultLocked()
        let before = link.sent.count
        m.freezeForSecondVault()
        XCTAssertEqual(link.sent.count, before + 1)
        XCTAssertEqual(link.sent.last, .forget, "the watch shows the second vault's pins: none")
        XCTAssertEqual(store.pinnedIDs, ["a"], "the real pins are kept")
        m.frozen = false   // DuressEffects.realVaultOpened
        m.vaultUnlocked(store: MemoryItemStore(snapshot()), isPro: true)
        guard case .replace(let codes)? = link.sent.last else { return XCTFail() }
        XCTAssertEqual(codes.map(\.id), ["a"])
    }

    func test_pinned_codes_stay_visible_without_pro() {
        let (m, link, store, _) = make()
        let currentVault = SwitchableItemStore(snapshot())
        m.vaultUnlocked(store: currentVault, isPro: true)
        m.toggle("a", snapshot: snapshot(), isPro: true)
        currentVault.failLoads = true
        let loadCount = currentVault.loadCount
        m.planChanged(isPro: false, store: currentVault)
        XCTAssertEqual(currentVault.loadCount, loadCount, "a downgrade revokes without reading the vault")
        XCTAssertEqual(link.sent.last, .forget, "the watch gets no secret without Pro (unchanged)")
        XCTAssertEqual(store.codes(at: t59).count, 1, "showing an already pinned code is not re-gated")
    }
}

/// A vault that only returns one snapshot.
final class MemoryItemStore: ItemStore, @unchecked Sendable {
    let snapshot: StoreSnapshot
    init(_ snapshot: StoreSnapshot) { self.snapshot = snapshot }
    func load() throws -> StoreSnapshot { snapshot }
    func commit(_ change: StoreChange) throws {}
}

/// A readable store that can simulate an I/O failure after unlock for plan-transition coverage.
final class SwitchableItemStore: ItemStore, @unchecked Sendable {
    struct Unreadable: Error {}
    var snapshot: StoreSnapshot
    var failLoads = false
    private(set) var loadCount = 0
    init(_ snapshot: StoreSnapshot) { self.snapshot = snapshot }
    func load() throws -> StoreSnapshot {
        loadCount += 1
        if failLoads { throw Unreadable() }
        return snapshot
    }
    func commit(_ change: StoreChange) throws {}
}

/// A vault whose read fails.
final class FailingItemStore: ItemStore, @unchecked Sendable {
    struct Unreadable: Error {}
    func load() throws -> StoreSnapshot { throw Unreadable() }
    func commit(_ change: StoreChange) throws {}
}
