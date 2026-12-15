import Foundation
import AppSharedMac
import LGKCore

/// Settings › Backups › Automatic backups to keep (Windows `automatic_backup_count`, `vault.py` `_rolling_backup`): after
/// each save the vault as it is then is copied to `Backups/automatic-<ms>/`, laid out like a safety copy (the records
/// sealed under the vault's key in `records.bin`, `desktop-profile.bin`, `Attachments/` cloned), and only the newest
/// `count` are kept. With the count at 0 (Off) no copy is made and older ones stay, as on Windows. The Recovery centre
/// lists them with the safety copies, and puts one back through the same gated restore.
///
/// A master password change gives the vault a new key, which only the `before-restore-` copies follow (`MacVault`
/// re-seals them). `key-check.bin` in each copy tells whether it still opens under the vault's key; one that doesn't
/// can never be restored, so it is left out of the list and removed at the next prune.
@MainActor
enum MacAutomaticBackups {
    nonisolated static let prefix = "automatic-"
    nonisolated static let keyCheckName = "key-check.bin"

    /// True while an automatic copy is being made (its files are written off the main thread): a restore waits.
    private(set) static var isWriting = false
    /// The count to keep for one more copy, asked for by a save made while a copy was being written.
    private static var pendingKeep: Int?

    nonisolated static let pruneDeferredNotice = String(localized: "Automatic backups couldn't be verified, so pruning was skipped. Your copies were kept.")

    /// One copy's sealed files and where they go: sealed on the main actor (the vault's key), written off it.
    private struct Job: Sendable {
        let keyCheck: Data
        let records: Data
        let backups: URL
        let profileFile: URL
        let attachments: URL
        let profileID: ObjectIdentifier
    }

    /// The complete automatic copies of the vault in `directory`, newest first (readable or not).
    static func copies(in directory: URL) -> [MacFullBackup.SafetyCopy] {
        let folder = MacFullBackup.backupsFolder(directory)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        return names.compactMap { name -> MacFullBackup.SafetyCopy? in
            guard name.hasPrefix(prefix), let ms = Int64(name.dropFirst(prefix.count)),
                  FileManager.default.fileExists(atPath: folder.appendingPathComponent(name).appendingPathComponent("records.bin").path)
            else { return nil }
            return MacFullBackup.SafetyCopy(folder: folder.appendingPathComponent(name, isDirectory: true), createdAtMillis: ms)
        }.sorted { $0.createdAtMillis > $1.createdAtMillis }
    }

    /// True when `copy` was sealed under `profile`'s key (its key check opens).
    static func opens(_ copy: MacFullBackup.SafetyCopy, with profile: DesktopProfileStore) -> Bool {
        verification(copy, with: profile) == .current
    }

    /// The copies the Recovery centre can put back.
    static func restorable(in profile: DesktopProfileStore) -> [MacFullBackup.SafetyCopy] {
        copies(in: profile.directory).filter { opens($0, with: profile) }
    }

    /// Writes one copy of `records` (and the profile's `desktop-profile.bin` and `Attachments/`) under a temporary name,
    /// renamed when complete.
    @discardableResult
    static func write(records: [String: JSONValue], revision: Int64, profile: DesktopProfileStore,
                      now: Date = Date()) throws -> MacFullBackup.SafetyCopy {
        try place(job(records: records, revision: revision, profile: profile), now: now)
    }

    private static func job(records: [String: JSONValue], revision: Int64, profile: DesktopProfileStore) throws -> Job {
        Job(keyCheck: try profile.sealRecords([:], revision: 0), records: try profile.sealRecords(records, revision: revision),
            backups: MacFullBackup.backupsFolder(profile.directory), profileFile: profile.fileURL,
            attachments: profile.attachmentsURL, profileID: ObjectIdentifier(profile))
    }

    /// The file work of `write`, with no access to the key: safe to run off the main thread.
    nonisolated private static func place(_ job: Job, now: Date) throws -> MacFullBackup.SafetyCopy {
        let fm = FileManager.default
        let backups = job.backups
        try fm.createDirectory(at: backups, withIntermediateDirectories: true)
        var ms = Int64(now.timeIntervalSince1970 * 1000)
        while fm.fileExists(atPath: backups.appendingPathComponent(prefix + "\(ms)").path) { ms += 1 }
        let target = backups.appendingPathComponent(prefix + "\(ms)", isDirectory: true)
        let tmp = backups.appendingPathComponent(".\(prefix)\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: tmp, withIntermediateDirectories: false)
            try job.keyCheck.write(to: tmp.appendingPathComponent(keyCheckName))
            try job.records.write(to: tmp.appendingPathComponent("records.bin"))
            if fm.fileExists(atPath: job.profileFile.path) {
                try fm.copyItem(at: job.profileFile, to: tmp.appendingPathComponent(DesktopProfileStore.fileName))
            }
            // APFS clones the files, so unchanged documents take no extra space.
            if fm.fileExists(atPath: job.attachments.path) {
                try fm.copyItem(at: job.attachments, to: tmp.appendingPathComponent(DesktopProfileStore.attachmentsName))
            }
            try fm.moveItem(at: tmp, to: target)
        } catch {
            try? fm.removeItem(at: tmp)
            throw error
        }
        return MacFullBackup.SafetyCopy(folder: target, createdAtMillis: ms)
    }

    private enum CopyVerification: Equatable { case current, oldKey, uncertain }
    private enum FileVerification: Equatable { case opened, wrongKey, uncertain }

    /// A valid key check and records file distinguish a current copy from one sealed under an old key. Read and
    /// format errors remain uncertain: pruning must preserve those copies.
    private static func verification(_ copy: MacFullBackup.SafetyCopy, with profile: DesktopProfileStore) -> CopyVerification {
        func check(_ url: URL) -> FileVerification {
            do { _ = try profile.openRecords(url); return .opened }
            catch let error as CryptoBoxError where error == .authenticationFailed { return .wrongKey }
            catch { return .uncertain }
        }
        // Check records even when the key check fails authentication: damaged check metadata must not make a
        // current, restorable copy look like one made under an old key.
        let keyCheck = check(copy.folder.appendingPathComponent(keyCheckName))
        let records = check(copy.folder.appendingPathComponent("records.bin"))
        if keyCheck == .uncertain || records == .uncertain { return .uncertain }
        if records == .opened { return .current }
        if keyCheck == .wrongKey, records == .wrongKey { return .oldKey }
        return .uncertain
    }

    /// Keeps the newest `keep` verified copies; removes verified old-key copies and unfinished temporary folders.
    /// If listing or opening any candidate is uncertain, leaves the entire backup tree untouched and calls
    /// `onUncertain`. `newest`, the copy just written, is kept first whatever its time: with the clock set back,
    /// older copies can carry later times.
    @discardableResult
    static func prune(profile: DesktopProfileStore, keep: Int, newest: MacFullBackup.SafetyCopy? = nil,
                      onUncertain: () -> Void = {}) -> [MacFullBackup.SafetyCopy] {
        let fm = FileManager.default
        let backups = MacFullBackup.backupsFolder(profile.directory)
        guard fm.fileExists(atPath: backups.path) else { return [] }
        let names: [String]
        do { names = try fm.contentsOfDirectory(atPath: backups.path) }
        catch { onUncertain(); return [] }

        var candidates: [MacFullBackup.SafetyCopy] = []
        for name in names where name.hasPrefix(prefix) {
            guard let millis = Int64(name.dropFirst(prefix.count)) else { onUncertain(); return copies(in: profile.directory) }
            candidates.append(MacFullBackup.SafetyCopy(folder: backups.appendingPathComponent(name, isDirectory: true),
                                                       createdAtMillis: millis))
        }
        candidates.sort { $0.createdAtMillis > $1.createdAtMillis }
        let checked = candidates.map { ($0, verification($0, with: profile)) }
        guard !checked.contains(where: { $0.1 == .uncertain }) else {
            onUncertain()
            return copies(in: profile.directory)
        }

        for name in names where name.hasPrefix(".\(prefix)") {
            try? fm.removeItem(at: backups.appendingPathComponent(name))
        }
        let newestName = newest?.name
        let current = checked.compactMap { $0.1 == .current ? $0.0 : nil }
        let oldKey = checked.compactMap { $0.1 == .oldKey ? $0.0 : nil }
        let ordered = current.filter { $0.name == newestName } + current.filter { $0.name != newestName }
        var kept: [MacFullBackup.SafetyCopy] = []
        for copy in ordered {
            if kept.count < keep { kept.append(copy) } else { try? fm.removeItem(at: copy.folder) }
        }
        for copy in oldKey { try? fm.removeItem(at: copy.folder) }
        return kept
    }

    /// After each commit while unlocked: one copy, then the prune, when the count isn't Off and no restore is running.
    /// A failed copy changes nothing else (the vault is saved already). The vault is read and sealed on the main actor,
    /// the files are written off it; saves made meanwhile are folded into one more copy of the vault as it is then.
    @MainActor static func wire(lock: MacLockModel, defaults: UserDefaults = AppSettings.shared.defaults) {
        lock.onCommit.append { [weak lock] _ in
            // The duress password's second vault leaves no automatic copies (sub-plan 08).
            guard let lock, !lock.isSecondSession else { return }
            let keep = MacExtraSettings.automaticBackupCount(defaults)
            guard keep > 0 else { return }
            requestCopy(lock: lock, keep: keep)
        }
    }

    private static func requestCopy(lock: MacLockModel, keep: Int) {
        guard !isWriting else { pendingKeep = keep; return }
        isWriting = true
        Task { @MainActor [weak lock] in
            var next: Int? = keep
            while let count = next, let current = lock {
                pendingKeep = nil
                await copyNow(lock: current, keep: count)
                next = pendingKeep
            }
            pendingKeep = nil
            isWriting = false
        }
    }

    private static func copyNow(lock: MacLockModel, keep: Int) async {
        guard !lock.isSecondSession, !MacFullBackup.anyInFlight, let job = prepare(lock: lock) else { return }
        let made = await Task.detached(priority: .utility) { try? MacAutomaticBackups.place(job, now: Date()) }.value
        // Pruned only in the same unlocked session: a lock or a profile switch meanwhile leaves it to the next save.
        guard let made, let profile = lock.desktopProfile, ObjectIdentifier(profile) == job.profileID,
              !lock.isSecondSession, !MacFullBackup.anyInFlight else { return }
        prune(profile: profile, keep: keep, newest: made) { lock.localDataNotice = pruneDeferredNotice }
    }

    /// The sealed copy of the vault as it is now; the profile (and its key) is not held past this call.
    private static func prepare(lock: MacLockModel) -> Job? {
        guard let profile = lock.desktopProfile, let snap = try? lock.store?.load() else { return nil }
        return try? job(records: snap.records, revision: snap.revision, profile: profile)
    }
}
