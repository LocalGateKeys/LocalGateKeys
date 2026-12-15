import Foundation
import Observation
import WidgetKit
import AppShared

/// The app's one pin list, over the live WatchConnectivity link.
@MainActor
enum WatchCodes {
    static let shared = WatchCodesModel(link: SystemWatchLink.shared)
}

/// Sends one `WatchMessage` to the paired watch's LocalGateKeys app (the live one is `SystemWatchLink`).
@MainActor
protocol WatchSending: AnyObject {
    /// A watch is paired and has the LocalGateKeys watch app installed.
    var isAvailable: Bool { get }
    func send(_ message: WatchMessage)
    func setRefreshHandler(_ handler: (@MainActor () -> Void)?)
}

extension WatchSending {
    func setRefreshHandler(_ handler: (@MainActor () -> Void)?) {}
}

/// UX plan workstream 12, iPhone side: which 2FA codes are pinned to the Apple Watch, and when the watch
/// gets them or forgets them. Pins (item ids, no secret) and the first pinned codes' secrets live in
/// `PinnedCodeStore` (app-group defaults and the app's shared Keychain group) so the widgets can show them too.
/// The secrets leave the phone only in a `WatchMessage` over WatchConnectivity (encrypted between the paired
/// devices by Apple; never through a server), and only on the Pro plan, like all 2FA. Pinning is Pro; a code
/// already pinned is still shown by the widgets on any plan.
@MainActor @Observable
final class WatchCodesModel {
    static let forgetOnLockKey = "watch.forgetOnLock"

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored let pinStore: PinnedCodeStore
    @ObservationIgnored let link: any WatchSending
    /// Asks WidgetKit to rebuild the codes widgets' timelines; called after every change to `pinStore`.
    @ObservationIgnored private let reloadWidgets: @MainActor () -> Void
    private(set) var pins: [String]
    /// "Forget on watch" when the vault locks (default off: the watch keeps working with the phone away). Also
    /// deletes the widgets' copy of the secrets, and hides them from the moment the vault would auto-lock.
    var forgetOnLock: Bool {
        didSet {
            defaults.set(forgetOnLock, forKey: Self.forgetOnLockKey)
            if !forgetOnLock, !frozen { pinStore.expiresAt = nil; reloadWidgets() }
        }
    }
    /// Only an unlocked vault writes secrets: a commit finishing after the lock writes nothing.
    @ObservationIgnored private var isUnlocked = false
    /// The current plan gates every fresh copy sent to the watch.
    @ObservationIgnored private var isPro = false
    /// Commits from a closed or superseded vault must not update this vault's pins.
    @ObservationIgnored private var activeStoreID: ObjectIdentifier?
    /// Resolve recovery requests from the live vault only. Keeping a weak store reference avoids retaining a
    /// snapshot or code list across a lock, background deadline, or vault replacement.
    @ObservationIgnored private weak var activeStore: (any ItemStore)?
    /// Tracks only whether this process has put any code on the watch; it never retains a secret.
    @ObservationIgnored private var watchMayContainCodes = false
    /// Sub-plan 08: the open vault is the duress password's second vault. The real vault's pins and the widgets' data
    /// stay as they are (never pruned or wiped); a pin tap there changes nothing. The watch shows the second vault's
    /// own pins, which are none (scan 2026-11-12 APL-I1).
    var frozen = false

    /// The second vault opened (review M1): freezes the pins and hides the widgets' codes now (the data stays; the
    /// next real unlock shows them again), so the real vault's codes never show beside the second vault. The watch
    /// gets the second vault's pinned codes (none) whatever "Forget on watch" says, so it matches the phone.
    func freezeForSecondVault() {
        frozen = true
        isUnlocked = false
        activeStoreID = nil
        activeStore = nil
        pinStore.expiresAt = Date()
        reloadWidgets()
        link.send(.forget)   // nothing is stored about this: every real unlock sends the real pins again
        watchMayContainCodes = false
    }
    /// The newest snapshot written this unlock (an older one arriving late is ignored).
    @ObservationIgnored private var lastRevision: Int64 = -1

    /// `defaults` holds the "forget on lock" setting and, before this version, the pin list (moved once into
    /// `pinStore`). `pinStore` defaults to the shared store the widgets read.
    init(link: any WatchSending, defaults: UserDefaults = .standard, pinStore: PinnedCodeStore? = nil,
         reloadWidgets: @escaping @MainActor () -> Void = { WidgetCenter.shared.reloadAllTimelines() }) {
        let store = pinStore ?? WatchCodesModel.sharedStore()
        store.migrateLegacy(from: defaults)
        self.link = link; self.defaults = defaults; self.pinStore = store; self.reloadWidgets = reloadWidgets
        pins = store.pinnedIDs
        forgetOnLock = defaults.bool(forKey: Self.forgetOnLockKey)
        link.setRefreshHandler { [weak self] in self?.republishAfterWatchStorageFailure() }
    }

    /// The store in the app group's defaults and the codes' own Keychain group (`LGK_CODES_KEYCHAIN_GROUP`, which
    /// holds nothing else). No usable group (unsigned build): nothing is stored. A copy an earlier build of this
    /// branch wrote to the app-only or the shared group is deleted.
    static func sharedStore() -> PinnedCodeStore {
        for old in [AppGroup.appKeychainAccessGroup, AppGroup.keychainAccessGroup] {
            if let group = AppGroup.usableGroup(old), group != AppGroup.codesKeychainAccessGroup {
                SystemKeychainAccess(accessGroup: group).delete(key: PinnedCodeStore.secretsKey)
            }
        }
        let keychain: any KeychainAccess
        if let group = AppGroup.codesKeychainAccessGroup { keychain = SystemKeychainAccess(accessGroup: group) }
        else { keychain = NoKeychainAccess() }
        return PinnedCodeStore(defaults: UserDefaults(suiteName: AppGroup.identifier) ?? .standard, keychain: keychain)
    }

    var watchAvailable: Bool { link.isAvailable }
    func isPinned(_ itemID: String) -> Bool { !frozen && pins.contains(itemID) }
    var canPinMore: Bool { pins.count < WatchMessage.maxPins }

    enum ToggleResult: Equatable { case pinned, unpinned, limitReached, needsPro }

    /// "Show on Apple Watch" / unpin for one item, then the whole pinned set is sent again (so an unpinned
    /// secret is removed from the watch and from the widgets' store).
    @discardableResult
    func toggle(_ itemID: String, snapshot: StoreSnapshot, isPro: Bool) -> ToggleResult {
        let pinning = !pins.contains(itemID)
        if frozen { return isPro ? .limitReached : .needsPro }
        if pinning && !isPro { return .needsPro }
        self.isPro = isPro
        guard let next = WatchPins.toggle(itemID, in: pins) else { return .limitReached }
        pins = next
        pinStore.pinnedIDs = pins
        publish(snapshot: snapshot, isPro: isPro, forceWatchUpdate: true)
        return pinning ? .pinned : .unpinned
    }

    /// The real vault unlocked: replace the watch's whole state, including an empty set. This also clears secrets
    /// left on the watch by an older app version after its local pin list was pruned.
    func vaultUnlocked(store: any ItemStore, isPro: Bool = false) {
        guard !frozen else { return }
        isUnlocked = true
        self.isPro = isPro
        activeStoreID = ObjectIdentifier(store)
        activeStore = store
        lastRevision = -1
        pinStore.expiresAt = nil
        guard let snapshot = try? store.load() else {
            clearPublishedCodes()
            return
        }
        publish(snapshot: snapshot, isPro: isPro, forceWatchUpdate: true)
    }

    /// A committed snapshot (an edit, a delete, an import, a sync run), while unlocked: pins whose item was
    /// deleted or lost its 2FA are dropped, and the widgets and watch receive the complete allowed pinned set.
    func refresh(snapshot: StoreSnapshot, from store: (any ItemStore)? = nil, isPro: Bool? = nil) {
        guard isUnlocked else { return }
        if let store, activeStoreID != ObjectIdentifier(store) { return }
        if let isPro { self.isPro = isPro }
        publish(snapshot: snapshot, isPro: self.isPro, forceWatchUpdate: false)
    }

    private func publish(snapshot: StoreSnapshot, isPro: Bool, forceWatchUpdate: Bool) {
        guard snapshot.revision >= lastRevision else { return }
        lastRevision = snapshot.revision
        let priorPins = pins
        let codes = WatchPins.codes(pins: pins, snapshot: snapshot)
        // 2FA lock: a sealed secret never goes to the widgets or the watch (no keys here), but its pin is kept.
        let live = WatchPins.pinsWithTOTP(pins: pins, snapshot: snapshot)
        if pins.contains(where: { !live.contains($0) }) {
            pins = pins.filter { live.contains($0) }
            pinStore.pinnedIDs = pins
        }
        // Travel mode (feature pack §2): hidden items stay pinned but leave the widgets until it is turned off.
        let hide = hidden(snapshot)
        let allowed = hide.isEmpty ? codes : codes.filter { !hide.contains($0.id) }
        // Unlock must rewrite even an empty set to remove stale pre-fix secrets.
        pinStore.replace(allowed)
        reloadWidgets()
        if isPro, !allowed.isEmpty {
            link.send(.replace(allowed))
            watchMayContainCodes = true
        } else if forceWatchUpdate || watchMayContainCodes || priorPins != pins {
            forgetWatch()
        }
    }

    /// Items kept off the widgets, the watch and "Copy code" on this iPhone: travel-hidden items (feature pack §2) and
    /// logins whose access rules need an owner check (§4, scan 2026-11-15 S-L2).
    @ObservationIgnored var hidden: (StoreSnapshot) -> Set<String> = { snapshot in
        AutoFillGate.codesOmitted(snapshot, travel: TravelModeBox.shared.current, today: RecordDigest.today())
    }

    /// The app went to the background unlocked: with "Forget on lock", the widgets stop showing codes at
    /// `lockDeadline` (Unix seconds; nil: already locked), even if the app is suspended or killed before the
    /// lock is processed.
    func didEnterBackground(lockDeadline: Int64?) {
        guard forgetOnLock, !frozen else { return }
        pinStore.expiresAt = Date(timeIntervalSince1970: TimeInterval(lockDeadline ?? 0))
        reloadWidgets()
    }

    /// Back in the foreground and still unlocked: the codes show again.
    func foregroundedUnlocked() {
        guard isUnlocked else { return }
        pinStore.expiresAt = nil
        reloadWidgets()
    }

    /// The vault locked (also at launch, which starts locked): with "Forget on watch" on, the widgets' store and
    /// watch drop every secret. The next real unlock republishes the current allowed pinned set.
    func vaultLocked() {
        isUnlocked = false
        activeStoreID = nil
        activeStore = nil
        guard forgetOnLock, !frozen else { return }
        pinStore.forgetSecrets()
        reloadWidgets()
        forgetWatch()
    }

    /// "Erase this iPhone's vault": always revoke the watch copy, even if an earlier refresh already pruned the pins.
    func vaultErased() {
        isUnlocked = false
        activeStoreID = nil
        activeStore = nil
        guard !frozen else { return }   // an erase in the second vault never touches the real vault's pins
        pins = []
        pinStore.removeAll()
        reloadWidgets()
        forgetWatch()
    }

    /// The plan changed while this vault stayed open. A downgrade revokes the watch without depending on a readable
    /// vault; an upgrade rebuilds its allowed set from the current snapshot.
    func planChanged(isPro: Bool, store: any ItemStore) {
        guard isUnlocked, !frozen, activeStoreID == ObjectIdentifier(store) else { return }
        self.isPro = isPro
        guard isPro else {
            forgetWatch()
            return
        }
        guard let snapshot = try? store.load() else {
            clearPublishedCodes()
            return
        }
        publish(snapshot: snapshot, isPro: true, forceWatchUpdate: true)
    }

    /// 2FA keys changed state without a vault commit (unlock, explicit lock, or timer expiry).
    func twoFactorStateChanged(snapshot: StoreSnapshot?, from store: (any ItemStore)? = nil) {
        guard isUnlocked, !frozen else { return }
        if let store, activeStoreID != ObjectIdentifier(store) { return }
        guard let snapshot else {
            clearPublishedCodes()
            return
        }
        publish(snapshot: snapshot, isPro: isPro, forceWatchUpdate: true)
    }

    private func clearPublishedCodes() {
        pinStore.forgetSecrets()
        reloadWidgets()
        forgetWatch()
    }

    private func forgetWatch() {
        link.send(.forget)
        watchMayContainCodes = false
    }

    /// The watch sends this when its Keychain left a pending-write marker. Only an unlocked vault can republish
    /// the current allowed codes. Reload the live snapshot and reapply current plan and visibility rules; never
    /// replay codes captured before a lock deadline or background transition.
    private func republishAfterWatchStorageFailure() {
        guard isUnlocked, !frozen, pinStore.expiresAt.map({ $0 > Date() }) ?? true else { return }
        guard isPro, let store = activeStore, activeStoreID == ObjectIdentifier(store) else {
            forgetWatch()
            return
        }
        guard let snapshot = try? store.load() else {
            clearPublishedCodes()
            return
        }
        publish(snapshot: snapshot, isPro: isPro, forceWatchUpdate: true)
    }
}
