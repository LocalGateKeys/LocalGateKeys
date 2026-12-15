import Foundation
import AppSharedMac

/// The Mac's local 2FA lock records (spec 2026-12-02 sections 2 and 8): the desktop vault's
/// `payload["preferences"]["totp_lock"]` and `["totp_share_locks"]` (collection id -> lock, the owner's), kept in this vault's desktop profile (`desktop-profile.bin`, never synced).
/// The profile is held weakly: it goes (and its key with it) when the vault locks.
@MainActor
final class DesktopProfileTwoFactorPrefs: TwoFactorLockPrefs {
    nonisolated static let preferencesKey = "preferences"
    nonisolated static let lockKey = "totp_lock"
    nonisolated static let shareLocksKey = "totp_share_locks"

    private weak var profile: DesktopProfileStore?

    init(profile: DesktopProfileStore) { self.profile = profile }

    func loadLock() -> TOTPLockRecord? {
        guard let contents = try? profile?.load() else { return nil }
        return Self.lock(in: contents.payload)
    }

    func saveLock(_ lock: TOTPLockRecord?) throws {
        guard let profile else { throw DesktopProfileStore.Failure.io("locked") }
        var contents = try profile.load()
        contents.payload = Self.payload(contents.payload, with: lock)
        try profile.save(contents)
    }

    func loadShareLocks() -> [String: TOTPLockRecord] {
        guard let contents = try? profile?.load() else { return [:] }
        return Self.shareLocks(in: contents.payload)
    }

    func saveShareLock(_ lock: TOTPLockRecord?, for collectionID: String) throws {
        guard let profile else { throw DesktopProfileStore.Failure.io("locked") }
        var contents = try profile.load()
        contents.payload = Self.payload(contents.payload, shareLock: lock, for: collectionID)
        try profile.save(contents)
    }

    /// The valid share lock records in a desktop payload (an entry that is not valid is left out).
    nonisolated static func shareLocks(in payload: [String: JSONValue]) -> [String: TOTPLockRecord] {
        guard case .object(let prefs)? = payload[preferencesKey], case .object(let map)? = prefs[shareLocksKey] else { return [:] }
        var out: [String: TOTPLockRecord] = [:]
        for (cid, value) in map { if let lock = TOTPLockRecord(value) { out[cid] = lock } }
        return out
    }

    /// `payload` with the share lock of `collectionID` set (nil removes it; an empty map is removed).
    nonisolated static func payload(_ payload: [String: JSONValue], shareLock lock: TOTPLockRecord?,
                                    for collectionID: String) -> [String: JSONValue] {
        var out = payload
        var prefs: [String: JSONValue] = [:]
        if case .object(let o)? = payload[preferencesKey] { prefs = o }
        var map: [String: JSONValue] = [:]
        if case .object(let m)? = prefs[shareLocksKey] { map = m }
        map[collectionID] = lock?.json
        prefs[shareLocksKey] = map.isEmpty ? nil : .object(map)
        out[preferencesKey] = .object(prefs)
        return out
    }

    /// The record in a desktop payload, nil when missing or not valid.
    nonisolated static func lock(in payload: [String: JSONValue]) -> TOTPLockRecord? {
        guard case .object(let prefs)? = payload[preferencesKey] else { return nil }
        return TOTPLockRecord(prefs[lockKey])
    }

    /// `payload` with the record set (nil removes it); the other preferences stay as they are.
    nonisolated static func payload(_ payload: [String: JSONValue], with lock: TOTPLockRecord?) -> [String: JSONValue] {
        var out = payload
        var prefs: [String: JSONValue] = [:]
        if case .object(let o)? = payload[preferencesKey] { prefs = o }
        prefs[lockKey] = lock?.json
        out[preferencesKey] = .object(prefs)
        return out
    }
}

extension MacLockModel {
    /// The vault opened: the 2FA lock reads this vault's record and rewrites this Mac's local copies (Recently deleted,
    /// item history, and the kept Windows trash and history in the desktop profile) together with the store.
    func attachTwoFactorLock() {
        let lock = TwoFactorLock.shared
        if let profile = desktopProfile {
            lock.prefs = DesktopProfileTwoFactorPrefs(profile: profile)
        } else {
            lock.prefs = DefaultsTwoFactorPrefs(defaults: lock.defaults)   // never a previous vault's profile
        }
        lock.reloadSettings()
        // The 2FA password must differ from the master password (not in a second session, whose password is another).
        lock.sameAsUnlockPassword = isSecondSession ? nil : Self.masterPasswordCheck(directory: vaultDirectory)
        lock.store = store
        lock.rewriteLocal = { [weak self] scope, body in
            guard let self else { return nil }
            return try self.rewriteTwoFactorLocal(scope: scope, body)
        }
    }

    /// The check behind `TwoFactorLock.sameAsUnlockPassword`: the master key file opened without the unlock's throttle
    /// count. Nil (cannot tell) when the file has a key file or YubiKey; false when the file cannot be read.
    nonisolated static func masterPasswordCheck(directory: URL) -> (@Sendable (String) -> Bool)? {
        if let file = try? MasterPasswordUnlock.readKeyFile(directory: directory), !(file.factors ?? []).isEmpty { return nil }
        return { candidate in
            guard let file = try? MasterPasswordUnlock.readKeyFile(directory: directory), (file.factors ?? []).isEmpty,
                  var key = try? file.open(password: candidate) else { return false }
            for i in key.indices { key[i] = 0 }
            return true
        }
    }

    /// Prepares a 2FA lock switch for the Mac-local data and the desktop profile (unsynced copies of records) and
    /// returns the write, nil when nothing changes. Nothing is written until the returned closure runs.
    func rewriteTwoFactorLocal(scope: TOTPMapScope? = nil,
                               _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> TwoFactorLock.LocalWrite? {
        var data: (old: LocalData, new: LocalData)?
        if let old = localData {
            let next = try old.mappingTOTP(scope: scope, body)
            if next != old { data = (old, next) }
        }
        var prof: (store: DesktopProfileStore, old: DesktopProfileStore.Contents, new: DesktopProfileStore.Contents)?
        if let profile = desktopProfile {
            let contents = try profile.load()
            if contents != .empty {
                var next = contents
                if case .object(let payload) = try TOTPLock.mapAll(.object(contents.payload), scope: scope, body) {
                    next.payload = payload
                }
                next.unsynced = try contents.unsynced.map { try TOTPLock.mapAll($0, scope: scope, body) }
                if next != contents { prof = (profile, contents, next) }
            }
        }
        guard data != nil || prof != nil else { return nil }
        return TwoFactorLock.LocalWrite(
            write: { [weak self] in
                if let data { try self?.commitLocalData(data.new) }
                do {
                    if let prof { try prof.store.save(prof.new) }
                } catch {
                    if let data { try? self?.commitLocalData(data.old) }
                    throw error
                }
            },
            undo: { [weak self] in
                if let prof { try? prof.store.save(prof.old) }
                if let data { try self?.commitLocalData(data.old) }
            })
    }
}
