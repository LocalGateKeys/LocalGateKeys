import Foundation
import Observation
import LGKCore
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// Where this device keeps its local 2FA lock records (contract 2026-12-02 sections 2 and 8: the pref that keeps a lock
/// on while it seals no secret). iPhone: the app group's defaults, per profile. Mac: the desktop vault's
/// `payload["preferences"]["totp_lock"]` and `["totp_share_locks"]` (`DesktopProfileTwoFactorPrefs`, set at unlock).
@MainActor
protocol TwoFactorLockPrefs: AnyObject {
    func loadLock() -> TOTPLockRecord?
    func saveLock(_ lock: TOTPLockRecord?) throws
    /// The share locks this device turned on as the owner, by collection id (members keep none).
    func loadShareLocks() -> [String: TOTPLockRecord]
    func saveShareLock(_ lock: TOTPLockRecord?, for collectionID: String) throws
}

/// The records as JSON text in UserDefaults. A record holds no secret a sealed dict does not already carry.
@MainActor
final class DefaultsTwoFactorPrefs: TwoFactorLockPrefs {
    static let lockKey = "settings.totpLockRecord"
    static let shareLocksKey = "settings.totpShareLocks"
    let defaults: UserDefaults
    init(defaults: UserDefaults) { self.defaults = defaults }
    func loadLock() -> TOTPLockRecord? {
        defaults.string(forKey: ProfileScope.defaultsPrefix + Self.lockKey).flatMap { TOTPLockRecord(jsonText: $0) }
    }
    func saveLock(_ lock: TOTPLockRecord?) throws {
        if let lock { defaults.set(lock.jsonText, forKey: ProfileScope.defaultsPrefix + Self.lockKey) }
        else { defaults.removeObject(forKey: ProfileScope.defaultsPrefix + Self.lockKey) }
    }
    func loadShareLocks() -> [String: TOTPLockRecord] {
        let stored = defaults.dictionary(forKey: ProfileScope.defaultsPrefix + Self.shareLocksKey) ?? [:]
        var out: [String: TOTPLockRecord] = [:]
        for (cid, value) in stored {
            if let text = value as? String, let lock = TOTPLockRecord(jsonText: text) { out[cid] = lock }
        }
        return out
    }
    func saveShareLock(_ lock: TOTPLockRecord?, for collectionID: String) throws {
        var stored: [String: String] = [:]
        for (cid, l) in loadShareLocks() { stored[cid] = l.jsonText }
        stored[collectionID] = lock?.jsonText
        if stored.isEmpty { defaults.removeObject(forKey: ProfileScope.defaultsPrefix + Self.shareLocksKey) }
        else { defaults.set(stored, forKey: ProfileScope.defaultsPrefix + Self.shareLocksKey) }
    }
}

/// Which lock an action is for (contract 8): the personal one, or the share lock of a shared collection.
enum TwoFactorScope: Hashable, Sendable {
    case personal
    case share(String)
}

/// Why a 2FA lock action did not happen, in the person's language.
enum TwoFactorLockFailure: Error, Equatable {
    case locked, wrongPassword, tooShort, mismatch, notOn, alreadyOn, sameAsUnlockPassword, wait(seconds: Int64), failed
    case recoveryFormat, noRecovery, wrongRecoveryCode
    /// Contract 8: the change would put a 2FA code under a share lock into two shared collections (`totp_share_multi`).
    case shareMulti
    /// Contract 8 "Only the owner": a share lock action by someone who does not own that share (`totp_share_owner`).
    case notOwner

    var message: String {
        switch self {
        case .locked: TwoFactorLock.unlockFirstMessage
        case .wrongPassword: String(localized: "twofa.lock.wrongPassword", defaultValue: "That 2FA password is not right.")
        case .tooShort: String(localized: "twofa.lock.tooShort", defaultValue: "Use at least 8 characters for the 2FA password.")
        case .mismatch: String(localized: "twofa.lock.mismatch", defaultValue: "The two 2FA passwords are not the same.")
        case .notOn: String(localized: "twofa.lock.notOn", defaultValue: "The 2FA lock is not on.")
        case .alreadyOn: String(localized: "twofa.lock.alreadyOn", defaultValue: "The 2FA lock is already on.")
        case .sameAsUnlockPassword: String(localized: "twofa.lock.sameAsUnlock", defaultValue: "Use a different password from the one that unlocks LocalGateKeys.")
        case .wait(let seconds): String(localized: "twofa.lock.wait", defaultValue: "Too many wrong tries. Try again in \(seconds) seconds.")
        case .failed: String(localized: "twofa.lock.failed", defaultValue: "The 2FA lock could not be changed. Nothing was changed.")
        case .recoveryFormat: String(localized: "twofa.lock.recovery.format", defaultValue: "That is not a recovery code. It has 25 letters and digits.")
        case .noRecovery: String(localized: "twofa.lock.recovery.none", defaultValue: "This 2FA lock has no recovery code. Remove the 2FA keys to start again.")
        case .wrongRecoveryCode: String(localized: "twofa.lock.recovery.wrong", defaultValue: "That recovery code is not right.")
        case .shareMulti: String(localized: "twofa.lock.shareMulti", defaultValue: "A 2FA code in a locked shared collection can be in only one shared collection. Nothing was changed.")
        case .notOwner: String(localized: "twofa.lock.shareOwner", defaultValue: "Only the person who shared this collection can change its 2FA lock.")
        }
    }

    static func from(_ error: Error) -> TwoFactorLockFailure {
        if let f = error as? TwoFactorLockFailure { return f }
        switch error as? TOTPLockError {
        case .locked?: return .locked
        case .wrongPassword?: return .wrongPassword
        case .passwordTooShort?: return .tooShort
        case .recoveryFormat?: return .recoveryFormat
        case .noRecovery?: return .noRecovery
        case .shareMulti?: return .shareMulti
        default: return .failed
        }
    }
}

/// The 2FA locks on this device (contract `docs/superpowers/specs/2026-12-02-totp-lock.md`): the personal lock and
/// the share locks of shared collections (section 8). The unlocked 2FA keys are kept per key_id, each with its own
/// timer from its unlock moment and the same unlock time, refused-key_id memory and wipe; one throttle counts every
/// wrong 2FA password and recovery code. Nothing here is synced: the on/off state is derived from the stored data,
/// the unlock time is this device's choice. Keys and entered passwords are wiped at expiry, on "Lock 2FA now", when
/// the vault locks and (iPhone) when the app goes to the background with a timer under one hour.
@MainActor
@Observable
final class TwoFactorLock {
    /// The apps' lock: its wrong-try counts are also kept in this device's Keychain, so they survive a restart.
    static let shared: TwoFactorLock = {
        let lock = TwoFactorLock()
        lock.throttleStore = TwoFactorLock.systemThrottleStore()
        return lock
    }()

    /// The Keychain that keeps the wrong-try counts across restarts (owner decision D7), in the access group the
    /// app's other device-only items use.
    nonisolated static func systemThrottleStore() -> TOTPThrottleStore {
        TOTPThrottleStore(keychain: SystemTOTPThrottleKeychain(accessGroup: AppGroup.keychainAccessGroup))
    }

    nonisolated static let secondsKey = "settings.totpUnlockSeconds"
    nonisolated static let lockedMessage = String(localized: "twofa.lock.locked", defaultValue: "2FA codes are locked. Unlock them in LocalGateKeys.")
    /// A Settings or share action that needs the 2FA codes unlocked (new recovery code, stop sharing...).
    nonisolated static let unlockFirstMessage = String(localized: "twofa.lock.unlockFirst", defaultValue: "Unlock 2FA codes first.")
    nonisolated static let lockedLabel = String(localized: "twofa.lock.lockedLabel", defaultValue: "2FA locked")
    nonisolated static let sealedEditorLabel = String(localized: "twofa.lock.sealedInEditor", defaultValue: "2FA set up (locked)")
    nonisolated static let leftOutNote = String(localized: "twofa.lock.leftOut", defaultValue: "2FA codes are locked, so the 2FA secrets of locked logins were left out.")
    nonisolated static let enableWarning = String(localized: "twofa.lock.enableIntro", defaultValue: "Choose a 2FA password that is different from your master password. After that, 2FA codes stay locked until you enter it. You also get a recovery code in case you forget it. Update LocalGateKeys on all your phones and computers first; older versions show these logins without 2FA.")

    /// The key_ids unlocked now. Views read it (or `isUnlocked`), so they redraw at unlock and at lock.
    private(set) var unlockedKeyIDs: Set<String> = []
    /// When each unlocked key_id locks again, for display (the countdown); missing with "until the vault locks". The
    /// lock itself follows each entry's monotonic deadline, so setting the wall clock back cannot extend an unlock.
    private(set) var expiries: [String: Date] = [:]
    /// Bumped when a sealed dict of another key_id was opened in the background, so its views redraw.
    private(set) var otherKeysRevision = 0
    /// The person chose this device's unlock time: 30, 60, 300 (default), 3600 or 0 (until the vault locks).
    var unlockSeconds: Int64 = TOTPLock.defaultUnlockSeconds {
        didSet {
            let valid = TOTPLock.unlockSeconds(unlockSeconds)
            if valid != unlockSeconds { unlockSeconds = valid; return }
            guard unlockSeconds != oldValue else { return }   // the same choice again keeps the running timers
            defaults.set(NSNumber(value: unlockSeconds), forKey: ProfileScope.defaultsPrefix + Self.secondsKey)
            if !entries.isEmpty { retime() }
        }
    }
    /// Bumped after every switch, so a settings screen re-reads the status.
    private(set) var revision = 0

    /// Any 2FA key is unlocked.
    var isUnlocked: Bool { !unlockedKeyIDs.isEmpty }

    func isUnlocked(keyID: String?) -> Bool {
        guard let keyID else { return false }
        return unlockedKeyIDs.contains(keyID)
    }

    func expiresAt(keyID: String?) -> Date? {
        guard let keyID else { return nil }
        return expiries[keyID]
    }

    private struct Entry {
        var keys: TOTPLockKeys
        var unlockedAt: (instant: ContinuousClock.Instant, date: Date)
        var deadline: ContinuousClock.Instant?
        var expiresAt: Date?
    }

    /// The unlocked keys by key_id, and one reader over all of them.
    @ObservationIgnored private var entries: [String: Entry] = [:]
    @ObservationIgnored private var ring: TOTPLockKeys?
    @ObservationIgnored private var expiryTask: Task<Void, Never>?
    @ObservationIgnored var prefs: any TwoFactorLockPrefs
    @ObservationIgnored var defaults: UserDefaults
    /// The open vault's store (set by each app at unlock): the unlock prompt of a sealed dict names its collection.
    @ObservationIgnored var store: (any ItemStore)?
    /// Wall time: only for `updated_at` stamps, the displayed expiry and the end of a wait saved for a restart.
    @ObservationIgnored var now: () -> Date = Date.init
    /// Monotonic time (keeps counting while the device sleeps) for the unlock timers and the throttle.
    @ObservationIgnored var clock: () -> ContinuousClock.Instant = { ContinuousClock.now }
    @ObservationIgnored var random: any RandomSource = SystemRandomSource()
    /// The lock whose key a save or move needed last (`TOTPLockError.locked`): the editor's unlock prompt asks for it.
    @ObservationIgnored private(set) var lockedScope: TwoFactorScope?
    /// Prepares this device's never-synced copies (Recently deleted, item history, the Mac's desktop profile) with
    /// the same change as the store (`scope`: which copies, by their own `kind` and `collection_ids`) and returns the
    /// write and its undo (nil: nothing changed). Set by each app at unlock; nil rewrites the store only. The local
    /// write runs first and is undone when the store commit fails, like Android.
    @ObservationIgnored var rewriteLocal: LocalRewrite?
    typealias LocalRewrite = @MainActor (_ scope: TOTPMapScope?,
                                         _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> LocalWrite?
    /// A prepared local rewrite: `write` applies it, `undo` puts the previous local data back.
    struct LocalWrite {
        var write: @MainActor () throws -> Void
        var undo: @MainActor () throws -> Void
    }
    /// Key_ids being opened in the background (`openOtherLater`).
    @ObservationIgnored private var openingOthers: Set<String> = []
    /// Whether a typed password is the one that unlocks the vault (a 2FA password must differ, contract 2). Set by
    /// each app at unlock where it can tell without counting a wrong unlock try (a password file without key file or
    /// YubiKey); nil: not known. Runs Argon2id, so it is called off the main actor. Every check counts (contract 2
    /// "Throttle"), so it is no faster way to guess the vault password than the 2FA throttle allows.
    @ObservationIgnored var sameAsUnlockPassword: (@Sendable (String) -> Bool)?
    /// Wrong 2FA passwords and recovery codes per target key_id (contract 8 "Throttle": the vault unlock's style, 5 wrong
    /// tries, then 30 s, doubling, at most 15 min). Only a successful unlock or recovery of that same key_id resets its
    /// counter; turn on, change and new recovery code never do. Each count is also saved in `throttleStore` (owner
    /// decision D7) and read back once per process, so quitting the app neither ends a wait nor resets a count.
    @ObservationIgnored private var throttle = TOTPLockThrottle()
    /// Where the wrong-try counts are kept between launches: the Keychain for `shared`; nil (this process only)
    /// for any other lock unless set. Set it before the first try.
    var throttleStore: TOTPThrottleStore? {
        get { throttle.store }
        set { throttle.store = newValue }
    }
    /// "Same as the unlock password" checks: their own counter, never reset by a success (5 free, then 30 s doubling,
    /// at most 15 min; contract 2 "Exact shared rules").
    @ObservationIgnored private var sameChecks = 0
    @ObservationIgnored private var sameWaitUntil: ContinuousClock.Instant?

    init(defaults: UserDefaults? = nil) {
        let d = defaults ?? AppSettings.shared.defaults
        self.defaults = d
        self.prefs = DefaultsTwoFactorPrefs(defaults: d)
        reloadSettings()
    }

    /// Reads this device's unlock time again (after a profile switch on the Mac).
    func reloadSettings() {
        let stored = (defaults.object(forKey: ProfileScope.defaultsPrefix + Self.secondsKey) as? NSNumber)?.int64Value
        let value = TOTPLock.unlockSeconds(stored)
        if value != unlockSeconds { unlockSeconds = value }
    }

    // MARK: reading

    /// One reader over every unlocked key (personal and share locks), or nil when none is unlocked. A key past its
    /// deadline is left out at once; the wipe and the observed change run in a Task, never inside a view update (the
    /// expiry task normally got there first).
    func currentKeys() -> TOTPLockKeys? {
        let t = clock()
        let due = entries.filter { $0.value.deadline.map { t >= $0 } ?? false }
        guard !due.isEmpty else { return ring }
        for (_, e) in due { e.keys.wipe() }
        Task { [weak self] in self?.expireDue() }
        return TOTPLockKeys.ring(entries.filter { due[$0.key] == nil }.map { $0.value.keys })
    }

    /// The plain secret of `totp` for a code: a plain secret as is, a sealed one only while its key is unlocked.
    /// Throws `TOTPLockError.locked` for a sealed secret whose key is locked; nil without 2FA. Never runs Argon2
    /// (callers draw on the main actor): a dict of another key_id is opened in the background and redraws then.
    func secret(of totp: [String: JSONValue]?) throws -> String? {
        _ = otherKeysRevision   // observed: redraw once another key_id is open
        _ = unlockedKeyIDs
        let keys = currentKeys()
        do {
            return try TOTPLock.secretOf(totp, keys: keys)
        } catch TOTPLockError.locked {
            if let totp { openOtherLater(totp) }
            throw TOTPLockError.locked
        }
    }

    /// The dict is sealed and its key is locked now: show "2FA locked" with Unlock, never a code.
    func isLocked(_ totp: [String: JSONValue]?) -> Bool {
        _ = unlockedKeyIDs   // observed: the view redraws at unlock and lock
        _ = otherKeysRevision
        guard let totp, TOTPLock.isSealed(totp) else { return false }
        if let keys = currentKeys(), case .string(let s)? = totp["sealed"], let keyID = TOTPLock.keyID(ofSealed: s),
           keys.canOpen(keyID) { return false }
        openOtherLater(totp)
        return true
    }

    /// Some live sealed secret cannot be opened now (an export leaves it out).
    func hasLockedSecrets(_ snapshot: StoreSnapshot) -> Bool {
        let keys = currentKeys()
        return Self.liveTOTP(snapshot).contains { t in
            guard TOTPLock.isSealed(t) else { return false }
            guard let keys, case .string(let s)? = t["sealed"], let keyID = TOTPLock.keyID(ofSealed: s) else { return true }
            return !keys.canOpen(keyID)
        }
    }

    /// A sealed dict of a key_id no unlocked key holds (contract 1: a concurrent enable elsewhere): its own `lock` is
    /// tried with each unlocked key's cached password off the main actor, once per key_id (a refused one is not tried
    /// again until that key locks).
    private func openOtherLater(_ totp: [String: JSONValue]) {
        guard case .string(let s)? = totp["sealed"], let keyID = TOTPLock.keyID(ofSealed: s),
              let lock = TOTPLock.lockOf(totp), lock.keyID == keyID, !openingOthers.contains(keyID) else { return }
        let tries = entries.values.map(\.keys).filter { $0.shouldTry(lock) }
        guard !tries.isEmpty else { return }
        openingOthers.insert(keyID)
        Task { [weak self] in
            let opened = await Task.detached(priority: .userInitiated) { tries.contains { $0.openOther(lock) } }.value
            guard let self else { return }
            self.openingOthers.remove(keyID)
            if opened { self.otherKeysRevision += 1 }
        }
    }

    /// Opens, off the main actor, every other key_id's lock among the live sealed dicts with the cached password of
    /// `keys` (turn off and the store rewrites then open what they can; the rest is kept as it is).
    private func openOthers(_ keys: TOTPLockKeys, in snapshot: StoreSnapshot) async {
        var seen = Set<String>()
        var locks: [TOTPLockRecord] = []
        for (_, wrapper) in snapshot.itemRecords {
            for t in TOTPLock.allTOTP(in: wrapper) where TOTPLock.isSealed(t) {
                guard case .string(let s)? = t["sealed"], let keyID = TOTPLock.keyID(ofSealed: s),
                      let lock = TOTPLock.lockOf(t), lock.keyID == keyID, keys.shouldTry(lock),
                      seen.insert(keyID).inserted else { continue }
                locks.append(lock)
            }
        }
        guard !locks.isEmpty else { return }
        let list = locks
        await Task.detached(priority: .userInitiated) { for lock in list { keys.openOther(lock) } }.value
    }

    /// Every live `totp` dict of the snapshot (logins, app logins, waiting items included).
    nonisolated static func liveTOTP(_ snapshot: StoreSnapshot) -> [[String: JSONValue]] {
        statusInput(snapshot).all
    }

    /// The live `totp` dicts for the personal status: `live` without the shared records (contract 8: typed items in
    /// shared collections follow their share lock, never the personal one), `sharedPlain` the shared records with a
    /// plain secret no share lock governs (without this device's prefs), `all` every live dict.
    nonisolated static func statusInput(_ snapshot: StoreSnapshot)
        -> (live: [[String: JSONValue]], sharedPlain: Int, all: [[String: JSONValue]]) {
        let g = TOTPShareLocks.governance(snapshot, personalPref: nil, sharePrefs: [:])
        var live: [[String: JSONValue]] = [], all: [[String: JSONValue]] = []
        for (id, wrapper) in snapshot.itemRecords where snapshot.meta[id]?.deleted != true {
            guard case .object(let w) = wrapper, case .object(let r)? = w["record"],
                  let t = VaultItem.totp(of: r) else { continue }
            all.append(t)
            if !g.sharedRecords.contains(id) { live.append(t) }
        }
        return (live, g.sharedPlain, all)
    }

    /// Who governs what (contract 8) with this device's prefs; a stale pref (a newer lock is live) is replaced on the
    /// way. A share pref is replaced by the collection's current lock, or dropped when it has none (turned off
    /// elsewhere), never created here: members learn a share lock from sealed items only.
    func governance(_ snapshot: StoreSnapshot) -> TOTPGovernance {
        let sharePrefs = prefs.loadShareLocks()
        let g = TOTPShareLocks.governance(snapshot, personalPref: prefs.loadLock(), sharePrefs: sharePrefs)
        if g.personal.prefIsStale, let lock = g.personal.lock { try? prefs.saveLock(lock) }
        // Contract 8: a stale share pref is replaced by the current lock, or dropped as soon as a status reads it
        // when the collection has none (turned off elsewhere) or is no longer shared.
        for (cid, state) in g.shares where state.prefIsStale && sharePrefs[cid] != nil {
            try? prefs.saveShareLock(state.lock, for: cid)
        }
        for cid in sharePrefs.keys where g.shares[cid] == nil {
            try? prefs.saveShareLock(nil, for: cid)
        }
        return g
    }

    /// The personal status.
    func status(_ snapshot: StoreSnapshot) -> TOTPLockStatus {
        governance(snapshot).personal
    }

    func status(_ store: any ItemStore) -> TOTPLockStatus? {
        guard let snap = try? store.load() else { return nil }
        return status(snap)
    }

    /// The status of `scope`: the personal lock, or one shared collection's share lock (off when it has none).
    func status(_ snapshot: StoreSnapshot, scope: TwoFactorScope) -> TOTPLockStatus {
        Self.status(governance(snapshot), scope: scope)
    }

    func status(_ store: any ItemStore, scope: TwoFactorScope) -> TOTPLockStatus? {
        guard let snap = try? store.load() else { return nil }
        return status(snap, scope: scope)
    }

    nonisolated static func status(_ g: TOTPGovernance, scope: TwoFactorScope) -> TOTPLockStatus {
        switch scope {
        case .personal: return g.personal
        case .share(let c): return g.shares[c] ?? TOTPLock.status(live: [], pref: nil)
        }
    }

    /// The scope whose current lock has `keyID` in `g` (a share lock, else personal).
    nonisolated static func scope(ofKeyID keyID: String?, in g: TOTPGovernance) -> TwoFactorScope {
        guard let keyID, let c = g.collection(forKeyID: keyID) else { return .personal }
        return .share(c)
    }

    /// The name of a shared collection, for the unlock prompt.
    nonisolated static func collectionName(_ collectionID: String, in snapshot: StoreSnapshot) -> String? {
        CollectionCatalog.collections(in: snapshot).first { $0.id == collectionID }.map { CollectionCatalog.displayName($0.name) }
    }

    /// The shared collection named in the unlock prompt of a sealed dict with `keyID` (nil: the personal lock).
    func promptCollectionName(forKeyID keyID: String?) -> String? {
        guard let keyID, let store, let snap = try? store.load(),
              case .share(let c) = Self.scope(ofKeyID: keyID, in: governance(snap)) else { return nil }
        return Self.collectionName(c, in: snap)
    }

    /// The locks the editor's unlock prompt tries (the lock a save or move needed last, else the personal one) and
    /// the collection it names.
    func pendingUnlock(_ store: any ItemStore) -> (locks: [TOTPLockRecord], collectionName: String?) {
        guard let snap = try? store.load() else { return ([], nil) }
        let g = governance(snap)
        let scope = lockedScope ?? .personal
        let locks = Self.unlockLocks(Self.status(g, scope: scope))
        if case .share(let c) = scope { return (locks, Self.collectionName(c, in: snap)) }
        return (locks, nil)
    }

    // MARK: unlock and lock

    /// Seconds left before another try at `keyID` (nil: the longest wait of any key_id), nil when a try is allowed.
    /// A key_id's saved count is read the first time it is asked for.
    func throttleRemaining(keyID: String? = nil) -> Int64? {
        guard let keyID else { return throttle.longestRemaining(instant: clock()) }
        return throttle.remaining(keyID: keyID, instant: clock(), wall: now())
    }

    /// Wrong tries counted for `keyID` (its saved count is read first).
    func throttleFailures(keyID: String) -> Int {
        throttle.failures(keyID: keyID, instant: clock(), wall: now())
    }

    /// The wait before another try at any of `locks`' key_ids, nil when a try is allowed.
    private func throttleRemaining(_ locks: [TOTPLockRecord]) -> Int64? {
        Set(locks.map(\.keyID)).compactMap { throttleRemaining(keyID: $0) }.max()
    }

    /// Seconds left before another "same as the unlock password" check, nil when one is allowed.
    func sameCheckRemaining() -> Int64? {
        guard let sameWaitUntil else { return nil }
        let left = sameWaitUntil - clock()
        guard left > .zero else { return nil }
        let (seconds, atto) = left.components
        return seconds + (atto > 0 ? 1 : 0)
    }

    private func noteSameCheck() {
        sameChecks += 1
        guard sameChecks >= 5 else { return }
        let doublings = min(sameChecks - 5, 5)
        sameWaitUntil = clock() + .seconds(min(Int64(30) << Int64(doublings), 900))
    }

    /// One 2FA password or recovery code try that opened none of `locks`: counted for each of their key_ids.
    private func noteTry(_ locks: [TOTPLockRecord]) {
        throttle.noteFailure(keyIDs: Set(locks.map(\.keyID)), instant: clock(), wall: now())
    }

    /// A successful unlock or recovery of `keyID`: only its own counter starts again.
    private func resetThrottle(_ keyID: String) {
        throttle.noteSuccess(keyID: keyID)
    }

    /// Opens the first of `locks` that `password` opens, off the main actor (Argon2id). A try that opened none counts
    /// for their key_ids, whatever the reason. A success (unlock, turn off, change password) resets the counter of
    /// the key_id it opened (contract 8 "Throttle").
    private func open(_ locks: [TOTPLockRecord], password: String) async throws -> (keys: TOTPLockKeys, lock: TOTPLockRecord) {
        guard !locks.isEmpty else { throw TwoFactorLockFailure.notOn }
        if let wait = throttleRemaining(locks) { throw TwoFactorLockFailure.wait(seconds: wait) }
        do {
            let opened = try await Task.detached(priority: .userInitiated) { () throws -> (keys: TOTPLockKeys, lock: TOTPLockRecord) in
                var wrong = false
                var last: Error = TOTPLockError.wrongPassword
                for lock in locks {
                    do { return (try TOTPLock.open(lock, password: password), lock) } catch {
                        last = error
                        if case TOTPLockError.wrongPassword? = error as? TOTPLockError { wrong = true }
                    }
                }
                throw wrong ? TOTPLockError.wrongPassword : last
            }.value
            resetThrottle(opened.lock.keyID)
            return opened
        } catch {
            noteTry(locks)
            if case TOTPLockError.wrongPassword? = error as? TOTPLockError { throw TwoFactorLockFailure.wrongPassword }
            throw TwoFactorLockFailure.from(error)
        }
    }

    /// The locks Unlock tries for `state`: every distinct lock of the current key_id, the current one first.
    nonisolated static func unlockLocks(_ state: TOTPLockStatus?) -> [TOTPLockRecord] {
        guard let state, let lock = state.lock else { return [] }
        return state.candidates.isEmpty ? [lock] : state.candidates
    }

    /// `open`, then a lock that opened and differs from this device's pref of the same key_id (the password changed
    /// on another device) replaces that pref.
    private func openRefreshingPref(_ locks: [TOTPLockRecord], password: String) async throws
        -> (keys: TOTPLockKeys, lock: TOTPLockRecord) {
        let opened = try await open(locks, password: password)
        refreshPrefs(with: opened.lock)
        return opened
    }

    private func refreshPrefs(with lock: TOTPLockRecord) {
        if let pref = prefs.loadLock(), pref.keyID == lock.keyID, pref != lock { try? prefs.saveLock(lock) }
        for (cid, pref) in prefs.loadShareLocks() where pref.keyID == lock.keyID && pref != lock {
            try? prefs.saveShareLock(lock, for: cid)
        }
    }

    /// The current lock of `scope` opened with `password`.
    private func openCurrent(_ state: TOTPLockStatus?, password: String) async throws
        -> (keys: TOTPLockKeys, lock: TOTPLockRecord) {
        guard let state, state.lock != nil else { throw TwoFactorLockFailure.notOn }
        return try await openRefreshingPref(Self.unlockLocks(state), password: password)
    }

    /// The personal 2FA password prompt's Unlock.
    func unlock(password: String, store: any ItemStore) async throws {
        try await unlock(password: password, store: store, scope: .personal)
    }

    /// Unlock `scope` (the personal lock, or a shared collection's share lock): its codes show until its timer (or
    /// the vault lock).
    func unlock(password: String, store: any ItemStore, scope: TwoFactorScope) async throws {
        let opened = try await openCurrent(status(store, scope: scope), password: password).keys
        install(opened)
        // Other key_ids under the same password (a concurrent enable elsewhere): opened in the background.
        if let snap = try? store.load() {
            Task { [weak self] in
                await self?.openOthers(opened, in: snap)
                self?.otherKeysRevision += 1
            }
        }
    }

    /// Unlock with given records: a scope's candidates (`unlockLocks`) or the `lock` of the sealed dict on screen.
    func unlock(password: String, locks: [TOTPLockRecord]) async throws {
        guard !locks.isEmpty else { throw TwoFactorLockFailure.notOn }
        install(try await openRefreshingPref(locks, password: password).keys)
    }

    /// Unlock with one record (the `lock` of the sealed dict on screen).
    func unlock(password: String, lock: TOTPLockRecord?) async throws {
        try await unlock(password: password, locks: lock.map { [$0] } ?? [])
    }

    /// Keeps `new` under its key_id with a fresh timer (an older key of that key_id is wiped).
    private func install(_ new: TOTPLockKeys) {
        let keyID = new.keyID
        if let old = entries[keyID]?.keys, old !== new { old.wipe() }
        let at = (instant: clock(), date: now())
        var entry = Entry(keys: new, unlockedAt: at, deadline: nil, expiresAt: nil)
        if unlockSeconds > 0 {
            entry.deadline = at.instant + .seconds(unlockSeconds)
            entry.expiresAt = at.date.addingTimeInterval(TimeInterval(unlockSeconds))
        }
        entries[keyID] = entry
        if lockedScope != nil { lockedScope = nil }
        rebuild()
        refreshWatchCodes()
    }

    /// A new unlock time re-times every unlocked key from its own unlock moment; one already past locks now.
    private func retime() {
        for keyID in Array(entries.keys) {
            guard var e = entries[keyID] else { continue }
            if unlockSeconds > 0 {
                e.deadline = e.unlockedAt.instant + .seconds(unlockSeconds)
                e.expiresAt = e.unlockedAt.date.addingTimeInterval(TimeInterval(unlockSeconds))
            } else {
                e.deadline = nil; e.expiresAt = nil
            }
            entries[keyID] = e
        }
        expireDue()
    }

    /// Wipes and drops every key past its deadline, then rebuilds the reader and the timer.
    private func expireDue() {
        let t = clock()
        var changed = false
        for (keyID, e) in entries where e.deadline.map({ t >= $0 }) ?? false {
            e.keys.wipe()
            entries[keyID] = nil
            changed = true
        }
        rebuild()
        if changed { refreshWatchCodes() }
    }

    /// The reader, the observed state and one timer for the earliest deadline.
    private func rebuild() {
        ring = TOTPLockKeys.ring(entries.values.map(\.keys))
        let ids = Set(entries.keys)
        if ids != unlockedKeyIDs { unlockedKeyIDs = ids }
        var dates: [String: Date] = [:]
        for (keyID, e) in entries { if let d = e.expiresAt { dates[keyID] = d } }
        if dates != expiries { expiries = dates }
        expiryTask?.cancel(); expiryTask = nil
        guard let next = entries.values.compactMap(\.deadline).min() else { return }
        expiryTask = Task { [weak self] in
            try? await Task.sleep(until: next + .milliseconds(50), clock: .continuous)
            guard !Task.isCancelled else { return }
            self?.expireDue()
        }
    }

    /// Locks one key_id (a share lock's Lock, a turn off): its key and password are wiped.
    func lock(keyID: String?) {
        guard let keyID, let e = entries[keyID] else { return }
        e.keys.wipe()
        entries[keyID] = nil
        rebuild()
        refreshWatchCodes()
    }

    /// "Lock 2FA now", vault lock: every key and cached password is wiped (personal and share locks).
    func lockNow() {
        lockNow(notifyWatch: true)
    }

    private func lockNow(notifyWatch: Bool) {
        expiryTask?.cancel(); expiryTask = nil
        for (_, e) in entries { e.keys.wipe() }
        entries = [:]
        rebuild()
        if notifyWatch { refreshWatchCodes() }
    }

    /// The vault locked: the codes lock with it, whatever the timers.
    func vaultLocked() {
        // The separate watch setting controls ordinary vault-lock behavior. Do not turn a vault lock into a
        // watch-forget when that setting is off.
        lockNow(notifyWatch: false)
        rewriteLocal = nil
        sameAsUnlockPassword = nil
        store = nil
        lockedScope = nil
    }

    /// Watch/widget copies are restricted to plain TOTP values: a 2FA key unlock must never export sealed seeds.
    private func refreshWatchCodes() {
        #if os(iOS)
        guard let store else { return }
        WatchCodes.shared.twoFactorStateChanged(snapshot: try? store.load(), from: store)
        #endif
    }

    /// iPhone: the app went to the background. A timer under one hour locks the codes now.
    func didEnterBackground() {
        if unlockSeconds > 0 && unlockSeconds < 3600 { lockNow() }
    }

    #if os(iOS)
    /// iPhone: the check behind `sameAsUnlockPassword` for the app password: the password file opened without counting
    /// a wrong try. Nil (cannot tell) without an app password or with a key file or YubiKey.
    nonisolated static func appPasswordCheck(_ store: AppPasswordStore?) -> (@Sendable (String) -> Bool)? {
        guard let store, store.isOn, !store.hasFactors else { return nil }
        return { candidate in
            guard store.isOn, !store.hasFactors, let file = try? store.readFile(),
                  var key = try? file.open(password: candidate) else { return false }
            for i in key.indices { key[i] = 0 }
            return true
        }
    }
    #endif

    /// Refuses a new 2FA password that unlocks the vault (where this app can tell, `sameAsUnlockPassword`). Every
    /// check counts in its own counter (contract 2 "Throttle"), so it is no faster oracle for the vault password.
    private func refuseUnlockPassword(_ password: String) async throws {
        guard let same = sameAsUnlockPassword else { return }
        if let wait = sameCheckRemaining() { throw TwoFactorLockFailure.wait(seconds: wait) }
        noteSameCheck()
        let matches = await Task.detached(priority: .userInitiated) { same(password) }.value
        if matches { throw TwoFactorLockFailure.sameAsUnlockPassword }
    }

    // MARK: switches (one store save each)

    /// Which records and local copies a switch rewrites (contract 8: personal and share actions never touch each
    /// other's records).
    private enum RewriteScope {
        /// Records the personal lock governs (never a shared record).
        case personal
        /// Records the share lock of the collection governs now.
        case share(String)
        /// Records the collection's share lock will govern once it is on (share turn on).
        case shareTurningOn(String)
    }

    private static func rewriteScope(_ scope: TwoFactorScope) -> RewriteScope {
        switch scope {
        case .personal: return .personal
        case .share(let c): return .share(c)
        }
    }

    /// Applies `body` to every `totp` dict of the records `scope` covers (one commit) and of this device's local
    /// copies it covers. Each changed record is re-stamped like a local edit (`updated_at` = max(now, old + 1)), so
    /// the switch syncs and wins over older copies. The local copies are prepared first, written before the store
    /// commit and put back when it fails, so a failure changes nothing. Returns the governance it read.
    @discardableResult
    private func rewrite(_ store: any ItemStore, _ scope: RewriteScope,
                         _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> TOTPGovernance {
        try rewrite(store, scope, body, perRecord: nil)
    }

    /// `rewrite` where `perRecord` (when given) rewrites the store records instead of `body`: it gets the governance,
    /// the item id, the stored records and one `totp` dict. Local copies always go through `body`.
    @discardableResult
    private func rewrite(_ store: any ItemStore, _ scope: RewriteScope,
                         _ body: ([String: JSONValue]) throws -> [String: JSONValue]?,
                         perRecord: ((TOTPGovernance, String, [String: JSONValue], [String: JSONValue]) throws
                                     -> [String: JSONValue]?)?) throws -> TOTPGovernance {
        lastRewriteCommitted = false
        let snap = try store.load()
        let g = governance(snap)
        let stamp = Int64(now().timeIntervalSince1970)
        var records = snap.records
        var changed = false
        for (id, wrapper) in snap.itemRecords {
            let included: Bool
            switch scope {
            case .personal: included = !g.sharedRecords.contains(id)
            case .share(let c): included = g.governor(ofItem: id) == .share(c)
            case .shareTurningOn(let c): included = g.sharedRecords.contains(id) && g.wouldGovern(c, itemID: id, in: snap.records)
            }
            guard included else { continue }
            let next: JSONValue?
            if let perRecord {
                next = try TOTPLock.rewrittenWrapper(wrapper, now: stamp) { try perRecord(g, id, snap.records, $0) }
            } else {
                next = try TOTPLock.rewrittenWrapper(wrapper, now: stamp, body)
            }
            if let next { records[id] = next; changed = true }
        }
        let localScope: TOTPMapScope
        switch scope {
        case .personal: localScope = g.personalScope()
        case .share(let c): localScope = g.shareScope(c)
        case .shareTurningOn(let c): localScope = g.shareScope(c, turningOn: true)
        }
        let local = try rewriteLocal?(localScope, body)
        try local?.write()
        guard changed else { return g }
        do {
            try store.commit(StoreChange(baseRevision: snap.revision, records: records, meta: snap.meta, sync: snap.sync))
        } catch {
            try? local?.undo()
            throw error
        }
        lastRewriteCommitted = true
        return g
    }

    /// The last `rewrite` committed a store change (a pref written after it is then not the only place the lock lives).
    @ObservationIgnored private var lastRewriteCommitted = false

    private func savePref(_ lock: TOTPLockRecord?, scope: TwoFactorScope) throws {
        switch scope {
        case .personal: try prefs.saveLock(lock)
        case .share(let c): try prefs.saveShareLock(lock, for: c)
        }
    }

    /// The pref written after the switch's rewrite (contract 8): after a committed rewrite a pref failure is not
    /// fatal (the pref is rebuilt from the live items, and a recovery code is still shown); when the rewrite committed
    /// nothing, the pref is the only place the change lives, so its failure is `failed`. Never logs the lock.
    private func savePrefAfterRewrite(_ lock: TOTPLockRecord?, scope: TwoFactorScope) throws {
        do { try savePref(lock, scope: scope) } catch {
            if !lastRewriteCommitted { throw TwoFactorLockFailure.failed }
        }
    }

    /// Contract 8 "Only the owner": a share lock's turn on, off, change, recover, new recovery code and forget need
    /// this person to own that share (checked here, not only in the views).
    private func requireOwner(_ scope: TwoFactorScope, store: any ItemStore) throws {
        guard case .share(let c) = scope else { return }
        guard let snap = try? store.load(), TOTPShareLocks.isOwner(c, in: snap) else { throw TwoFactorLockFailure.notOwner }
    }

    private func loadPref(_ scope: TwoFactorScope) -> TOTPLockRecord? {
        switch scope {
        case .personal: return prefs.loadLock()
        case .share(let c): return prefs.loadShareLocks()[c]
        }
    }

    /// A switch failed: a missing key says so (`locked`), anything else is `failed`.
    private static func switchFailure(_ error: Error) -> TwoFactorLockFailure {
        if case TOTPLockError.locked? = error as? TOTPLockError { return .locked }
        if let f = error as? TwoFactorLockFailure { return f }
        return .failed
    }

    /// Turn on: a new 2FA password (twice, at least 8 characters, not the unlock password) and unlock time. Personal:
    /// seals every plain secret of the records it governs (never a shared record). Share (the owner, contract 8):
    /// seals every secret of the typed items the collection will govern; one sealed under the personal lock or another
    /// share lock is opened first, so that key must be unlocked (else `locked`). Returns `left_plain` (live secrets that
    /// could not be sealed) and the recovery code to show once.
    func enable(password: String, confirmation: String, unlockSeconds: Int64, store: any ItemStore,
                scope: TwoFactorScope = .personal) async throws -> (leftPlain: Int, recoveryCode: String) {
        try requireOwner(scope, store: store)
        guard TOTPLock.isLongEnough(password) else { throw TwoFactorLockFailure.tooShort }
        guard password == confirmation else { throw TwoFactorLockFailure.mismatch }
        guard let snap = try? store.load() else { throw TwoFactorLockFailure.failed }
        let g = governance(snap)
        guard !Self.status(g, scope: scope).enabled else { throw TwoFactorLockFailure.alreadyOn }
        if case .share(let c) = scope, g.blocksTurningOn(c, in: snap) { throw TwoFactorLockFailure.shareMulti }
        try await refuseUnlockPassword(password)
        let random = self.random
        let made: (lock: TOTPLockRecord, keys: TOTPLockKeys, recoveryCode: String)
        do {
            made = try await Task.detached(priority: .userInitiated) { try TOTPLock.create(password: password, random: random) }.value
        } catch { throw TwoFactorLockFailure.from(error) }
        do {
            switch scope {
            case .personal:
                try rewrite(store, .personal) { try TOTPLock.sealing($0, keys: made.keys, lock: made.lock, random: random) }
            case .share(let c):
                let reader = TOTPLockKeys.ring([made.keys] + (currentKeys().map { [$0] } ?? []))
                try rewrite(store, .shareTurningOn(c)) { try TOTPLock.resealing($0, to: made.lock, keys: reader, random: random) }
            }
        } catch {
            made.keys.wipe()
            throw Self.switchFailure(error)
        }
        do { try savePrefAfterRewrite(made.lock, scope: scope) } catch {
            made.keys.wipe()
            throw error
        }
        self.unlockSeconds = unlockSeconds
        install(made.keys)
        revision += 1
        let left = status(store, scope: scope)?.plainCount ?? 0
        return (left, made.recoveryCode)
    }

    /// Turn off: the 2FA password opens every sealed secret of the scope's records, which are stored plain again. A
    /// dict it cannot open (another key_id under another password, or damaged) is kept as it is (contract 2 "Robust
    /// rewrites"); returns how many live ones of the scope stay sealed.
    @discardableResult
    func disable(password: String, store: any ItemStore, scope: TwoFactorScope = .personal) async throws -> Int {
        try requireOwner(scope, store: store)
        let opened = try await openCurrent(status(store, scope: scope), password: password).keys
        defer { opened.wipe() }
        if let snap = try? store.load() { await openOthers(opened, in: snap) }
        do {
            switch scope {
            case .personal:
                try rewrite(store, .personal) { (try? TOTPLock.unsealing($0, keys: opened)) ?? $0 }
            case .share(let c):
                // Contract 8: an item a higher-id locked collection governs once this lock is off is re-stored under
                // that lock when its key is unlocked; otherwise it is stored plain.
                let reader = TOTPLockKeys.ring([opened] + (currentKeys().map { [$0] } ?? []))
                let random = self.random
                try rewrite(store, .share(c), { (try? TOTPLock.unsealing($0, keys: opened)) ?? $0 },
                            perRecord: { g, id, records, t in
                    let plain = (try? TOTPLock.unsealing(t, keys: opened)) ?? t
                    guard !TOTPLock.isSealed(plain),
                          let target = Self.lockAfterShareOff(g, collectionID: c, itemID: id, records: records),
                          let reader, reader.canOpen(target.keyID) else { return plain }
                    return (try? TOTPLock.sealing(plain, keys: reader, lock: target, random: random)) ?? plain
                })
            }
            try savePrefAfterRewrite(nil, scope: scope)
        } catch { throw TwoFactorLockFailure.failed }
        lock(keyID: opened.keyID)
        revision += 1
        return status(store, scope: scope)?.sealedCount ?? 0
    }

    /// The share lock that governs `itemID` once the share lock of `collectionID` is off (a higher-id locked shared
    /// collection of it), nil when none (the item is stored plain).
    nonisolated static func lockAfterShareOff(_ g: TOTPGovernance, collectionID: String, itemID: String,
                                              records: [String: JSONValue]) -> TOTPLockRecord? {
        guard case .object(let w)? = records[itemID], case .object(let r)? = w["record"] else { return nil }
        let kind: String? = { if case .string(let s)? = r["kind"] { return s }; return nil }()
        let ns: String? = { if case .string(let s)? = w["ns"] { return s }; return nil }()
        let governor = g.governor(ns: ns, kind: kind, collections: CollectionCatalog.memberships(of: itemID, in: StoreSnapshot(records: records)),
                                  ignoringLockOf: collectionID)
        guard case .share(let other) = governor, other != collectionID else { return nil }
        return g.lock(of: other)
    }

    /// Writes `newLock` (same key_id) on every sealed dict of the scope, and as the pref when one is kept (or no sealed
    /// dict is left to carry it).
    private func relock(_ store: any ItemStore, scope: TwoFactorScope, from keyID: String, to newLock: TOTPLockRecord) throws {
        try rewrite(store, Self.rewriteScope(scope)) { TOTPLock.relocking($0, from: keyID, to: newLock) }
        if loadPref(scope) != nil || (status(store, scope: scope)?.sealedCount ?? 0) == 0 { try savePrefAfterRewrite(newLock, scope: scope) }
    }

    /// Change the 2FA password: TK and the recovery pair stay, every `lock` of that key_id is rewritten.
    func changePassword(old: String, new: String, confirmation: String, store: any ItemStore,
                        scope: TwoFactorScope = .personal) async throws {
        try requireOwner(scope, store: store)
        guard TOTPLock.isLongEnough(new) else { throw TwoFactorLockFailure.tooShort }
        guard new == confirmation else { throw TwoFactorLockFailure.mismatch }
        let state = status(store, scope: scope)
        guard state?.lock != nil else { throw TwoFactorLockFailure.notOn }
        let opened = try await openCurrent(state, password: old)
        do { try await refuseUnlockPassword(new) } catch { opened.keys.wipe(); throw error }
        let random = self.random
        var tk: [UInt8]
        do { tk = try opened.keys.currentKey() } catch { opened.keys.wipe(); throw TwoFactorLockFailure.locked }
        defer { for i in tk.indices { tk[i] = 0 } }
        let newLock: TOTPLockRecord
        do {
            let key = tk, keyID = opened.keys.keyID, oldLock = opened.lock
            newLock = try await Task.detached(priority: .userInitiated) {
                try TOTPLock.makeLock(tk: key, keyID: keyID, password: new, random: random, keeping: oldLock)
            }.value
            try relock(store, scope: scope, from: keyID, to: newLock)
        } catch {
            opened.keys.wipe()
            throw TwoFactorLockFailure.failed
        }
        opened.keys.wipe()
        install(TOTPLockKeys(tk: tk, keyID: newLock.keyID, password: TOTPLock.passwordBytes(new)))
        revision += 1
    }

    /// Recover (contract 7): the recovery code opens TK, a new 2FA password (twice, the same rules as a new one) gets
    /// a new lock that keeps the recovery pair, every `lock` of that key_id is rewritten, and the codes unlock. A
    /// malformed code is refused before any Argon2 and is not a counted try; a wrong one counts in the throttle.
    func recover(code: String, new: String, confirmation: String, store: any ItemStore,
                 scope: TwoFactorScope = .personal) async throws {
        try requireOwner(scope, store: store)
        guard TOTPRecoveryCode.normalize(code) != nil else { throw TwoFactorLockFailure.recoveryFormat }
        guard TOTPLock.isLongEnough(new) else { throw TwoFactorLockFailure.tooShort }
        guard new == confirmation else { throw TwoFactorLockFailure.mismatch }
        let state = status(store, scope: scope)
        guard state?.lock != nil else { throw TwoFactorLockFailure.notOn }
        let locks = Self.unlockLocks(state).filter(\.hasRecovery)
        guard !locks.isEmpty else { throw TwoFactorLockFailure.noRecovery }
        if let wait = throttleRemaining(locks) { throw TwoFactorLockFailure.wait(seconds: wait) }
        let found: (tk: [UInt8], lock: TOTPLockRecord)
        do {
            found = try await Task.detached(priority: .userInitiated) { () throws -> (tk: [UInt8], lock: TOTPLockRecord) in
                for lock in locks {
                    if let tk = try? TOTPLock.unwrapRecovery(lock, code: code) { return (tk, lock) }
                }
                throw TOTPLockError.wrongPassword
            }.value
            resetThrottle(found.lock.keyID)
        } catch {
            // No lock opened (a wrong code, or a damaged pair): one counted try for the key_id it was tried against.
            noteTry(locks)
            throw TwoFactorLockFailure.wrongRecoveryCode
        }
        var tk = found.tk
        defer { for i in tk.indices { tk[i] = 0 } }
        try await refuseUnlockPassword(new)
        let random = self.random
        let newLock: TOTPLockRecord
        do {
            let key = tk, keyID = found.lock.keyID, oldLock = found.lock
            newLock = try await Task.detached(priority: .userInitiated) {
                try TOTPLock.makeLock(tk: key, keyID: keyID, password: new, random: random, keeping: oldLock)
            }.value
            try relock(store, scope: scope, from: keyID, to: newLock)
        } catch {
            throw TwoFactorLockFailure.failed
        }
        install(TOTPLockKeys(tk: tk, keyID: newLock.keyID, password: TOTPLock.passwordBytes(new)))
        revision += 1
    }

    /// New (or first) recovery code for the scope's lock (contract 7): needs that key unlocked. Every `lock` of that
    /// key_id gets the new pair; the old code stops working once the new lock is live. Returns the code to show once.
    func newRecoveryCode(store: any ItemStore, scope: TwoFactorScope = .personal) async throws -> String {
        try requireOwner(scope, store: store)
        guard let state = status(store, scope: scope), let lock = state.lock else { throw TwoFactorLockFailure.notOn }
        guard let keys = currentKeys(), keys.canOpen(lock.keyID) else { throw TwoFactorLockFailure.locked }
        var tk: [UInt8]
        do { tk = try TOTPLock.keyOf(keys, keyID: lock.keyID) } catch { throw TwoFactorLockFailure.locked }
        defer { for i in tk.indices { tk[i] = 0 } }
        let random = self.random
        let made: (lock: TOTPLockRecord, code: String)
        do {
            let key = tk
            made = try await Task.detached(priority: .userInitiated) {
                try TOTPLock.newRecovery(for: lock, tk: key, random: random)
            }.value
            try relock(store, scope: scope, from: lock.keyID, to: made.lock)
        } catch {
            throw TwoFactorLockFailure.failed
        }
        revision += 1
        return made.code
    }

    /// "Forgot 2FA password" (the last resort, after a typed confirmation in the view): every secret sealed under
    /// the personal key is removed and the personal lock goes. Personal only: a share lock has no "forget"
    /// (contract 8); its owner turns it off or recovers it.
    func forget(store: any ItemStore) throws {
        let scope = TwoFactorScope.personal
        let keyID = status(store, scope: scope)?.lock?.keyID
        // Contract 8 "Forget": only dicts sealed under the scope's own key_id go; another key_id (a share key, a
        // foreign key) is never dropped.
        do {
            try rewrite(store, Self.rewriteScope(scope)) { t in
                guard let keyID, case .string(let s)? = t["sealed"], TOTPLock.keyID(ofSealed: s) == keyID else { return t }
                return nil
            }
            try savePrefAfterRewrite(nil, scope: scope)
        } catch { throw TwoFactorLockFailure.failed }
        lock(keyID: keyID)
        revision += 1
    }

    // MARK: writers

    /// `record` with its 2FA dict sealed under the lock that governs it after the save (contract 8) when the dict is
    /// new or changed since `original`. Throws `TOTPLockError.locked` when that lock is on and its key is locked (the
    /// editor asks for that 2FA password: `pendingUnlock`). `collections`: the record's collections after the save
    /// (the editor passes its chosen ones); nil reads the stored memberships.
    func sealingChanged(_ record: [String: JSONValue], original: [String: JSONValue]?,
                        snapshot: StoreSnapshot, collections: [String]? = nil) throws -> [String: JSONValue] {
        guard let t = VaultItem.totp(of: record), TOTPLock.hasTOTP(t) else { return record }
        if let original, VaultItem.totp(of: original) == t { return record }
        let g = governance(snapshot)
        let id = record["id"]?.stringValue
        let cids = collections ?? id.map { CollectionCatalog.memberships(of: $0, in: snapshot) } ?? []
        // Contract 8 "One shared collection per locked code": no new or changed 2FA secret into such an item.
        if g.isMultiLocked(ns: nil, kind: record["kind"]?.stringValue, collections: cids) { throw TOTPLockError.shareMulti }
        guard !TOTPLock.isSealed(t) else { return record }
        let governor = g.governor(ns: nil, kind: record["kind"]?.stringValue, collections: cids)
        guard let lock = g.lock(for: governor) else { return record }
        do {
            guard let keys = currentKeys() else { throw TOTPLockError.locked }
            return Self.replacingTOTP(in: record, with: try TOTPLock.sealing(t, keys: keys, lock: lock, random: random))
        } catch TOTPLockError.locked {
            lockedScope = Self.scope(of: governor)
            throw TOTPLockError.locked
        }
    }

    nonisolated static func scope(of governor: TOTPGovernor) -> TwoFactorScope {
        if case .share(let c) = governor { return .share(c) }
        return .personal
    }

    /// Contract 8 "Saving and moving": `change` (a collection move or a save over `base`) may move items of `itemIDs`
    /// between governing locks. Their 2FA secrets are opened and sealed again under the lock that governs them now
    /// (plain in a shared collection without a share lock) and the records re-stamped. Throws `TOTPLockError.locked`
    /// when a key involved is locked (the move asks to unlock it first). `governedBy`: the vault before the edit, when
    /// `base` already holds the edited record (its new secret must not vote for a current lock); else `base`.
    func resealedForMove(_ change: StoreChange, base: StoreSnapshot, itemIDs: [String],
                         governedBy: StoreSnapshot? = nil) throws -> StoreChange {
        let g = governance(governedBy ?? base)
        let stamp = Int64(now().timeIntervalSince1970)
        var out = change
        for id in itemIDs {
            guard let wrapper = out.records[id], TOTPLock.allTOTP(in: wrapper).contains(where: { TOTPLock.hasTOTP($0) }) else { continue }
            // Contract 8 "One shared collection per locked code": a 2FA item may not newly end up in two shared
            // collections while one of them has a share lock (nothing is changed).
            if g.isMultiLocked(id, in: out.records) && !g.isMultiLocked(id, in: base.records) { throw TOTPLockError.shareMulti }
            let before = g.governor(of: id, in: base.records)
            let after = g.governor(of: id, in: out.records)
            guard before != after else { continue }
            let target = g.lock(for: after)
            let keys = currentKeys()
            do {
                if let next = try TOTPLock.rewrittenWrapper(wrapper, now: stamp, {
                    try TOTPLock.resealing($0, to: target, keys: keys, random: random)
                }) { out.records[id] = next }
            } catch TOTPLockError.locked {
                // Ask for the key that is missing: the target's, else the one the secret is sealed under.
                if let target, !(keys?.canOpen(target.keyID) ?? false) {
                    lockedScope = Self.scope(of: after)
                } else {
                    let sealedKeyID = TOTPLock.allTOTP(in: wrapper).compactMap { t -> String? in
                        guard case .string(let s)? = t["sealed"] else { return nil }
                        return TOTPLock.keyID(ofSealed: s)
                    }.first
                    lockedScope = Self.scope(ofKeyID: sealedKeyID, in: g)
                }
                throw TOTPLockError.locked
            }
        }
        return out
    }

    /// Contract 8 "Stop sharing (owner)": the re-store run inside the stop's save (`ShareGroups.leave`), with the keys
    /// unlocked now (a ring: the share key and the personal key are both needed when the personal lock is on).
    func stopRestorer() -> @Sendable (StoreSnapshot, StoreSnapshot, String) throws -> [String: JSONValue] {
        let keys = currentKeys()
        let personalPref = prefs.loadLock(), sharePrefs = prefs.loadShareLocks()
        let random = self.random
        let stamp = Int64(now().timeIntervalSince1970)
        return { before, after, collectionID in
            try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: collectionID,
                                            personalPref: personalPref, sharePrefs: sharePrefs, keys: keys,
                                            now: stamp, random: random)
        }
    }

    /// Contract 8, a member leaving or forgetting a link: the re-store run inside the leave's save, never refused for
    /// 2FA reasons. Secrets sealed under the share lock are re-stored under their governing lock when the share key is
    /// unlocked now, else removed from this device's copy (`TOTPLock.leftBehind`).
    func leaveRestorer() -> @Sendable (StoreSnapshot, StoreSnapshot, String) throws -> [String: JSONValue] {
        let keys = currentKeys()
        let personalPref = prefs.loadLock(), sharePrefs = prefs.loadShareLocks()
        let random = self.random
        let stamp = Int64(now().timeIntervalSince1970)
        return { before, after, collectionID in
            (try? TOTPLock.restoringAfterStop(before: before, after: after, collectionID: collectionID,
                                              personalPref: personalPref, sharePrefs: sharePrefs, keys: keys,
                                              now: stamp, random: random, member: true)) ?? after.records
        }
    }

    /// The number of 2FA codes a member leaving `collectionID` now would remove from this device's copy (its share
    /// key is locked): the leave confirmation says so first (contract 8). 0 when none.
    func lockedOnLeave(_ collectionID: String, store: any ItemStore) -> Int {
        guard let snap = try? store.load() else { return 0 }
        return TOTPLock.lockedOnLeave(snap, collectionID: collectionID, personalPref: prefs.loadLock(),
                                      sharePrefs: prefs.loadShareLocks(), keys: currentKeys())
    }

    /// Contract 8 "Sharing a collection": the re-store run inside the share start's save (`ShareGroups.create`), with
    /// the keys unlocked now: personal-sealed secrets of the collection's typed items are stored plain (`locked` when
    /// the personal key is locked, `shareMulti` when a 2FA item in it is in a share-locked collection).
    func shareStarter() -> @Sendable (StoreSnapshot, StoreSnapshot, String) throws -> [String: JSONValue] {
        let keys = currentKeys()
        let personalPref = prefs.loadLock(), sharePrefs = prefs.loadShareLocks()
        let stamp = Int64(now().timeIntervalSince1970)
        return { before, after, collectionID in
            try TOTPLock.restoringForShareStart(before: before, after: after, collectionID: collectionID,
                                                personalPref: personalPref, sharePrefs: sharePrefs, keys: keys, now: stamp)
        }
    }

    /// Contract 8 "Stop sharing" for this device's local copies (Recently deleted, item history, the Mac's desktop
    /// profile): every copy sealed under the share lock of `collectionID` is re-stored under the lock that governs it
    /// once the share has ended (the personal lock when on, another share lock, else plain). Written now and returned
    /// for `undo` when the stop then fails. Throws `TOTPLockError.locked` when a key it needs is locked (nothing is
    /// changed then). Empty without a share lock.
    /// `member`: a member leaving or forgetting a link (`TOTPLock.leftBehind`): never needs a key, a copy whose share
    /// key is locked loses its sealed 2FA secret.
    func restoreLocalAfterStop(_ collectionID: String, store: any ItemStore, member: Bool = false) throws -> [LocalWrite] {
        guard let rewriteLocal else { return [] }
        let snap = try store.load()
        let personalPref = prefs.loadLock()
        var sharePrefs = prefs.loadShareLocks()
        let g = TOTPShareLocks.governance(snap, personalPref: personalPref, sharePrefs: sharePrefs)
        guard let shareKeyID = g.lock(of: collectionID)?.keyID else { return [] }
        sharePrefs[collectionID] = nil
        let ga = TOTPShareLocks.governance(snap, personalPref: personalPref, sharePrefs: sharePrefs,
                                           notShared: [collectionID], ignoringKeyID: shareKeyID)
        let keys = currentKeys()
        let random = self.random
        var governors: [TOTPGovernor] = [.personal, .sharedPlain]
        governors += ga.shares.keys.filter { ga.lock(of: $0) != nil }.map { TOTPGovernor.share($0) }
        var done: [LocalWrite] = []
        do {
            for governor in governors {
                let target = ga.lock(for: governor)
                let scope = TOTPMapScope(mapsUndecided: false) { o in
                    guard TOTPShareLocks.isRecordLike(o) else { return .look }
                    return ga.governor(ofCopy: o) == governor ? .map : .keep
                }
                let write = try rewriteLocal(scope) { t in
                    guard case .string(let s)? = t["sealed"], TOTPLock.keyID(ofSealed: s) == shareKeyID else { return t }
                    if member {
                        return TOTPLock.leftBehind(t, shareKeyID: shareKeyID, target: target, keys: keys, random: random)
                    }
                    return try TOTPLock.resealing(t, to: target, keys: keys, random: random)
                }
                guard let write else { continue }
                try write.write()
                done.append(write)
            }
        } catch {
            for write in done.reversed() { try? write.undo() }
            throw error
        }
        return done
    }

    /// The owner stopped sharing `collectionID`: its share lock pref goes.
    func shareStopped(_ collectionID: String) {
        if prefs.loadShareLocks()[collectionID] != nil { try? prefs.saveShareLock(nil, for: collectionID) }
        revision += 1
    }

    /// The earlier name of `resealedForMove`.
    func unsealedForSharing(_ change: StoreChange, base: StoreSnapshot, itemIDs: [String]) throws -> StoreChange {
        try resealedForMove(change, base: base, itemIDs: itemIDs)
    }

    /// Imported or restored records `ids` of `snap`: each plain 2FA secret is sealed under the lock that governs it.
    /// Throws `TOTPLockError.locked` when one needs a locked key (nothing is written).
    func sealImported(in snap: inout StoreSnapshot, ids: [String], random: any RandomSource) throws {
        let g = governance(snap)
        for id in ids {
            guard case .object(let w)? = snap.records[id], case .object(let rec)? = w["record"],
                  let t = VaultItem.totp(of: rec), TOTPLock.hasTOTP(t), !TOTPLock.isSealed(t) else { continue }
            let governor = g.governor(of: id, in: snap.records)
            guard let lock = g.lock(for: governor) else { continue }
            guard let keys = currentKeys(), keys.canOpen(lock.keyID) else {
                lockedScope = Self.scope(of: governor)
                throw TOTPLockError.locked
            }
            let sealed = try TOTPLock.sealing(t, keys: keys, lock: lock, random: random)
            var wrapper = w
            wrapper["record"] = .object(Self.replacingTOTP(in: rec, with: sealed))
            snap.records[id] = .object(wrapper)
        }
    }

    /// `record` with its 2FA dict replaced: a login's record-level `totp`, an app login's `payload.totp`.
    nonisolated static func replacingTOTP(in record: [String: JSONValue], with totp: [String: JSONValue]?) -> [String: JSONValue] {
        var r = record
        if r["kind"]?.stringValue == "app_login" {
            var payload = r["payload"]?.objectValue ?? [:]
            payload["totp"] = totp.map(JSONValue.object)
            r["payload"] = .object(payload)
        } else {
            r["totp"] = totp.map(JSONValue.object)
        }
        return r
    }

    /// Every sealed secret of `record` opened while its key is unlocked (item history's reveal); unchanged otherwise.
    func opening(_ record: [String: JSONValue]) -> [String: JSONValue] {
        guard let keys = currentKeys(),
              case .object(let o)? = try? TOTPLock.mapAll(.object(record), { (try? TOTPLock.unsealing($0, keys: keys)) ?? $0 })
        else { return record }
        return o
    }

    /// `record` holds a sealed 2FA secret anywhere (item history).
    nonisolated static func hasSealed(_ record: [String: JSONValue]) -> Bool {
        TOTPLock.allTOTP(in: .object(record)).contains { TOTPLock.isSealed($0) }
    }
}
