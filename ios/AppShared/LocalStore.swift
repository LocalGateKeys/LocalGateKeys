import Foundation
@_exported import LGKCore

public enum LocalStoreError: Error, Equatable {
    case noContainer
    /// No local key in the Keychain: the app has not been set up on this device.
    case noLocalKey
    case badLocalKey
    /// Store files are on this device but the local key is not (a restored backup: the key is device-only).
    /// Nothing can read them; the app offers Start fresh instead of making a new key over them.
    case vaultWithoutKey
    /// `commit` was based on an older revision.
    case stale(expected: Int64, actual: Int64)
    case corrupt(String)
    case io(String)
}

/// A store that hands every call to another one (the Mac's `PublishingItemStore`, which republishes AutoFill
/// identities after each commit). Code that needs the `LocalStore` underneath looks through it with
/// `LocalStore.underlying`.
public protocol ForwardingItemStore: ItemStore {
    var forwardedStore: any ItemStore { get }
}

/// The encrypted item store in the app-group container (`ItemStore`).
///
/// Layout of `directory`:
/// - `CURRENT` — the committed revision as ASCII decimal. It is the only commit point.
/// - `g<rev>/state.blob` — sealed state: revision, item index (id -> file), sync meta, sync group state.
/// - `g<rev>/i<n>.blob` — one sealed blob per record (its synced wrapper).
/// - `.lock` — `flock` target serializing writers across the app and the extension.
///
/// Every blob is `nonce(12) || AES-256-GCM(ciphertext || tag)` under the 256-bit local key from the
/// Keychain. AAD binds each blob to its revision (and item id), so blobs cannot be swapped between
/// generations or items.
///
/// Commit: write a full new generation into `tmp-<uuid>/` (each file fsynced), rename it to `g<rev+1>`,
/// then write `CURRENT` via temp file + fsync + rename. Readers resolve `CURRENT` first and read only
/// that generation, so they see the old generation or the new one, never a mix. A crash before the
/// final rename leaves the old revision current; stray `tmp-*`/newer `g*` dirs are removed on the next
/// commit. The previous generation is kept one commit longer so a reader racing a commit still finds
/// its files; a reader that loses that race (CURRENT moved and its generation was pruned) retries from
/// `CURRENT`, up to three reads in all (see `load`). Once the rename has published `CURRENT`, a failed
/// directory sync after it does not fail the commit (as on Android): the save stands, the previous
/// generation is still kept, and reporting a failure would only invite a duplicate save.
///
/// No password KDF exists on any path here: both the app and the AutoFill extension open the store
/// with the local key read from the Keychain.
public final class LocalStore: ItemStore, @unchecked Sendable {
    /// `store` itself when it is a `LocalStore`, else the `LocalStore` behind its forwarding wrappers; nil for any
    /// other store.
    public static func underlying(_ store: any ItemStore) -> LocalStore? {
        var current = store
        for _ in 0..<8 {
            if let local = current as? LocalStore { return local }
            guard let forwarding = current as? any ForwardingItemStore else { return nil }
            current = forwarding.forwardedStore
        }
        return nil
    }

    public let directory: URL
    private let key: [UInt8]
    private let random: any RandomSource
    private let lock = NSLock()
    /// Where each commit publishes `AppSettings.planFullRevision` (nil: not published).
    public var limitHints: AppSettings?
    /// Where each commit publishes the Safari fingerprint index (nil: not published). Best effort.
    public var safariIndex: (any SafariIndexPublishing)?
    /// Called with each committed snapshot (the app's pinned-code widgets). Best effort, on the committing thread.
    public var onCommit: (@Sendable (StoreSnapshot) -> Void)?
    /// Called with the snapshot a commit replaced and the commit itself (item history, feature pack §1). Best effort,
    /// on the committing thread, inside the store lock: keep it short (compute rows, then hop off).
    public var onHistory: (@Sendable (_ before: StoreSnapshot, _ change: StoreChange) -> Void)?
    /// The clock the sync base stores are stamped and aged with (seconds; a test seam).
    var baseClock: () -> Int64 = { Int64(Date().timeIntervalSince1970) }

    static let stateAAD = "localgatekeys|local-state|v1|"
    static let itemAAD = "localgatekeys|local-item|v1|"

    /// Opens the store with the local key already in the Keychain (app after unlock, AutoFill extension).
    public static func open(directory: URL, vault: any KeychainVault,
                            random: any RandomSource = SystemRandomSource(),
                            limitHints: AppSettings? = .shared) throws -> LocalStore {
        guard let key = try vault.read(.localKey) else { throw LocalStoreError.noLocalKey }
        let store = try LocalStore(directory: directory, key: key, random: random)
        store.limitHints = limitHints
        return store
    }

    /// The committed revision from the plain `CURRENT` file, readable without the key (the AutoFill extension
    /// checks it against `AppSettings.planFullRevision` before Face ID). nil when absent or unreadable.
    public static func committedRevision(directory: URL) -> Int64? {
        guard let data = FileManager.default.contents(atPath: directory.appendingPathComponent("CURRENT").path),
              let text = String(data: data, encoding: .ascii) else { return nil }
        return Int64(text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Main app first run: creates a random 256-bit local key in the Keychain when none exists, then opens.
    /// Store files without a key in the Keychain throw `vaultWithoutKey` (no key is written).
    public static func bootstrap(directory: URL, vault: any KeychainVault,
                                 random: any RandomSource = SystemRandomSource()) throws -> LocalStore {
        excludeFromBackup(directory)   // every bootstrap: directories made by older builds lack the flag
        removeSetAside(nextTo: directory)   // copies a forced Start fresh could not delete
        if try vault.read(.localKey) == nil {
            if hasStoreFiles(directory) { throw LocalStoreError.vaultWithoutKey }
            try vault.write(.localKey, random.bytes(count: 32))
        }
        return try open(directory: directory, vault: vault, random: random)
    }

    static let setAsidePrefix = "-unreadable-"

    /// Renames `directory` to `<name>-unreadable-<timestamp>` next to it (Start fresh, when it cannot be
    /// deleted). Nothing reads it again; `removeSetAside` deletes it later.
    public static func setAside(_ directory: URL, now: Int64) throws {
        let parent = directory.deletingLastPathComponent()
        var target = parent.appendingPathComponent(directory.lastPathComponent + setAsidePrefix + "\(now)", isDirectory: true)
        var n = 1
        while FileManager.default.fileExists(atPath: target.path) {
            target = parent.appendingPathComponent(directory.lastPathComponent + setAsidePrefix + "\(now)-\(n)", isDirectory: true)
            n += 1
        }
        try FileManager.default.moveItem(at: directory, to: target)
    }

    /// Best effort: deletes the set-aside copies of `directory` (`<name>-unreadable-*`). Errors are ignored.
    public static func removeSetAside(nextTo directory: URL) {
        let parent = directory.deletingLastPathComponent()
        let prefix = directory.lastPathComponent + setAsidePrefix
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: parent.path) else { return }
        for name in names where name.hasPrefix(prefix) {
            try? FileManager.default.removeItem(at: parent.appendingPathComponent(name, isDirectory: true))
        }
    }

    /// True when `directory` holds a committed store: `CURRENT` or a `g<rev>` generation.
    public static func hasStoreFiles(_ directory: URL) -> Bool {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory.path) else { return false }
        return names.contains { (name: String) -> Bool in
            name == "CURRENT" || (name.hasPrefix("g") && name.count > 1 && name.utf8.dropFirst().allSatisfy { $0 >= 0x30 && $0 <= 0x39 })
        }
    }

    /// The vault never goes into iCloud or computer backups: its key is device-only, so a restored copy of
    /// the files could never be opened. Best effort; a missing directory is skipped.
    static func excludeFromBackup(_ directory: URL) {
        guard FileManager.default.fileExists(atPath: directory.path) else { return }
        var url = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// A 32-byte key for another file of this vault (the iPhone's local data), HKDF of the local key under
    /// `info`. Never the local key itself.
    public func derivedKey(info: [UInt8]) -> [UInt8] {
        CryptoBox.hkdf(ikm: key, salt: [], info: info, length: 32)
    }

    init(directory: URL, key: [UInt8], random: any RandomSource) throws {
        guard key.count == 32 else { throw LocalStoreError.badLocalKey }
        self.directory = directory; self.key = key; self.random = random
        do { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        catch { throw LocalStoreError.io("create directory") }
        Self.excludeFromBackup(directory)
    }

    // MARK: ItemStore

    /// Reads the generation CURRENT names. A commit racing this read may move CURRENT and prune the
    /// generation being read (a missing `state.blob`/`iN.blob`, or no generation left). Only in that case,
    /// when CURRENT has moved past the revision being read, the read re-resolves CURRENT and retries (at
    /// most `maxReadAttempts` reads). If CURRENT has not moved, the error is thrown as is: a file missing
    /// from the current generation is damage or tampering, never retried away.
    public func load() throws -> StoreSnapshot {
        var attempt = 1
        while true {
            let current = try currentRevision()
            if current == 0 { return StoreSnapshot() }
            do {
                return try visibleSnapshot(current: current)
            } catch let e as LocalStoreError {
                guard attempt < Self.maxReadAttempts, Self.isMissingFile(e), try currentRevision() != current else { throw e }
                attempt += 1
            }
        }
    }

    static let maxReadAttempts = 3

    private static func isMissingFile(_ e: LocalStoreError) -> Bool {
        switch e {
        case .io(let m): return m.hasPrefix("missing ")
        case .corrupt(let m): return m.hasPrefix("no generation")
        default: return false
        }
    }

    /// Test seam: called after a generation's state blob was read, before its item blobs are.
    var afterStateRead: ((Int64) -> Void)?

    /// The generation CURRENT names. Only when that generation (or its state blob) is absent from disk,
    /// i.e. it never got there before a power loss, does this fall back to the newest older generation.
    /// Any other failure (I/O, authentication, corrupt data) throws: tampering or damage is reported,
    /// never silently rolled back, and `commit` refuses to run on top of it.
    private func visibleSnapshot(current: Int64) throws -> StoreSnapshot {
        if stateExists(current) { return try read(revision: current) }
        for rev in generations().filter({ $0 < current }).sorted(by: >) where stateExists(rev) {
            return try read(revision: rev)
        }
        throw LocalStoreError.corrupt("no generation at or below \(current)")
    }

    private func stateExists(_ rev: Int64) -> Bool {
        let path = generationURL(rev).appendingPathComponent("state.blob").path
        if access(path, F_OK) == 0 { return true }
        return errno != ENOENT   // anything but "absent" counts as present, so read() reports the real error
    }

    /// What every commit publishes after it lands: the Safari index, then `onCommit` (the pinned-code widgets and the
    /// watch). Also called when something outside the store changes what those may show (the list of items waiting
    /// for Pro, contract 2026-12-01), so they follow at once rather than at the next commit. Best effort: never throws.
    public func republish(_ snapshot: StoreSnapshot) {
        safariIndex?.publish(snapshot)   // never throws: a failed publish never fails the commit
        onCommit?(snapshot)
    }

    /// Commits are short (encrypt + write one generation), and the flock is held only for that. AppShared
    /// is extension-safe and cannot reach `UIApplication.beginBackgroundTask`; the main app runs sync runs
    /// and editor/delete commits inside a background task (`BackgroundTasking`), so it is not suspended
    /// while holding the flock in the app-group container (0xdead10cc).
    public func commit(_ change: StoreChange) throws {
        try lock.withLock {
            try withFileLock {
                let current = try currentRevision()
                // The revision readers actually see (CURRENT, or the fallback generation if it is missing).
                let seen: StoreSnapshot? = current == 0 ? nil : try visibleSnapshot(current: current)
                let visible = seen?.revision ?? 0
                guard change.baseRevision == visible else {
                    throw LocalStoreError.stale(expected: change.baseRevision, actual: visible)
                }
                // Share groups (sub-plan 07) are carried over unless this commit is about them.
                let shares: JSONValue?
                switch change.shares {
                case .keep: shares = seen?.shares
                case .set(let value): shares = value
                }
                // The collections migration marker (sub-plan 07) is carried over unless this commit sets it.
                let migrated = change.collectionsMigrated ?? (seen?.collectionsMigrated ?? false)
                // The kept identity (Leave sync) is carried over unless this commit sets it.
                let kept = change.keptIdentity(after: seen?.keptIdentity)
                let requestedSiblings = change.siblings(after: seen?.siblings ?? SyncSiblingStores())
                let siblingSnapshot = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync,
                                                    shares: shares, siblings: requestedSiblings)
                let siblings = SyncSiblings.capture(after: siblingSnapshot, now: baseClock())
                let rev = current + 1
                // Field merge base stores (contract 2026-12-01 F3): what the commit asks for (or the stored ones), then
                // R1/R2 and pruning (`SyncBases.capture`). With field merge off they are carried over untouched.
                var bases = change.bases(after: seen?.bases ?? SyncBaseStores())
                if SyncRunner.fieldMergeEnabled {
                    let after = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync, revision: rev,
                                              shares: shares, collectionsMigrated: migrated, keptIdentity: kept,
                                              bases: bases, siblings: siblings)
                    bases = SyncBases.capture(before: seen, after: after, grewOutside: change.bases != .keep,
                                              now: baseClock())
                }
                let fm = FileManager.default
                let tmp = directory.appendingPathComponent("tmp-\(UUID().uuidString)", isDirectory: true)
                // Set once the rename has made `CURRENT` name the new generation: from then on the commit stands.
                var published = false
                do {
                    try fm.createDirectory(at: tmp, withIntermediateDirectories: false)
                    try writeGeneration(records: change.records, meta: change.meta, sync: change.sync, shares: shares,
                                        collectionsMigrated: migrated, keptIdentity: kept, bases: bases, siblings: siblings, revision: rev,
                                        into: tmp)
                    let gen = generationURL(rev)
                    if fm.fileExists(atPath: gen.path) { try fm.removeItem(at: gen) } // leftover of a crashed commit
                    try fm.moveItem(at: tmp, to: gen)
                    try syncDirectory(directory)
                    try writeDurably(Array("\(rev)\n".utf8), to: directory.appendingPathComponent("CURRENT"),
                                     renamed: { published = true })
                } catch {
                    try? fm.removeItem(at: tmp)
                    guard published else {
                        if let e = error as? LocalStoreError { throw e }
                        throw LocalStoreError.io("\(error)")
                    }
                    // Only the directory sync after the rename failed: CURRENT already names the new generation,
                    // so the commit stands (reporting a failure would make the caller retry a write that took place).
                    NSLog("LocalStore: directory sync after publish failed: %@", String(describing: error))
                }
                prune(keepingFrom: rev - 1, current: rev)
                let committed = StoreSnapshot(records: change.records, meta: change.meta, sync: change.sync, revision: rev,
                                              shares: shares, collectionsMigrated: migrated, keptIdentity: kept,
                                              bases: bases, siblings: siblings)
                publishLimitHint(committed)
                republish(committed)
                if let seen { onHistory?(seen, change) }
            }
        }
    }

    /// Seals one generation's blobs (items, then state) into the existing folder `gen`, each fsynced.
    private func writeGeneration(records: [String: JSONValue], meta: [String: SyncMeta], sync: SyncGroupState?,
                                 shares: JSONValue?, collectionsMigrated: Bool, keptIdentity: KeptIdentity? = nil,
                                 bases: SyncBaseStores = SyncBaseStores(), siblings: SyncSiblingStores = SyncSiblingStores(),
                                 revision rev: Int64, into gen: URL) throws {
        var index: [JSONValue] = []
        for (n, id) in records.keys.sorted().enumerated() {
            let file = "i\(n).blob"
            let plain = try CanonicalJSON.encode(records[id]!, dialect: .utf8)
            try writeFileSynced(try seal(plain, aad: Self.itemAAD + "\(rev)|" + id), to: gen.appendingPathComponent(file),
                                flushDriveCache: false)
            index.append(.object(["id": .string(id), "file": .string(file)]))
        }
        var fields: [String: JSONValue] = [
            "v": .int(1), "revision": .int(rev), "items": .array(index),
            "meta": .object(meta.mapValues(Self.encodeMeta)),
            "sync": sync.map(Self.encodeSync) ?? .null,
        ]
        // Share groups (sub-plan 07): written only when there are some, so a store without shares is unchanged.
        // Sealed with the rest of the state; never part of any backup or export.
        if let shares { fields["shares"] = shares }
        // The Mac's collections migration marker: written only once set, so other stores are unchanged.
        if collectionsMigrated { fields["collections_migrated"] = .bool(true) }
        // The identity Leave sync kept (`KeptIdentity`): written only while there is one, so other stores are
        // unchanged. Sealed with the rest of the state; never part of any record, backup or export.
        if let keptIdentity { fields["kept_identity"] = keptIdentity.json }
        // Field merge base stores (`SyncBases`): written only while there are some, so other stores are unchanged. An
        // older build ignores both keys (and drops them at its next commit: no base, today's merge). Device-local:
        // never part of any record, view, backup or export.
        if let own = bases.own { fields["sync_bases"] = own }
        if !bases.shares.isEmpty { fields["share_sync_bases"] = .object(bases.shares) }
        if let own = siblings.own { fields["sync_siblings"] = own }
        if !siblings.shares.isEmpty { fields["share_sync_siblings"] = .object(siblings.shares) }
        let state = JSONValue.object(fields)
        try writeFileSynced(try seal(try CanonicalJSON.encode(state, dialect: .utf8), aad: Self.stateAAD + "\(rev)"),
                            to: gen.appendingPathComponent("state.blob"), flushDriveCache: false)
        // The one drive-cache flush for the whole generation: every blob above was handed to the drive by its own
        // fsync, and F_FULLFSYNC flushes the drive's cache (all of it, not just this folder) to stable storage. Done
        // before the caller moves the folder into place and writes CURRENT, so CURRENT never names a generation that
        // is not durable. One F_FULLFSYNC per blob cost about 4 ms each: 2.7 s for a 500-item commit (2026-11-25).
        try syncDirectory(gen)
    }

    /// Key rotation (`KeyRotation`): writes `snapshot` as generation `g<revision>` under `key` into `staging`
    /// (no `CURRENT`, no lock: the caller holds the vault lock and stages `CURRENT` itself).
    public static func stageGeneration(_ snapshot: StoreSnapshot, revision: Int64, key: [UInt8],
                                       random: any RandomSource, into staging: URL) throws {
        let staged = try LocalStore(directory: staging, key: key, random: random)
        let gen = staging.appendingPathComponent("g\(revision)", isDirectory: true)
        try? FileManager.default.removeItem(at: gen)
        try FileManager.default.createDirectory(at: gen, withIntermediateDirectories: false)
        try staged.writeGeneration(records: snapshot.records, meta: snapshot.meta, sync: snapshot.sync, shares: snapshot.shares,
                                   collectionsMigrated: snapshot.collectionsMigrated, keptIdentity: snapshot.keptIdentity,
                                   bases: snapshot.bases, siblings: snapshot.siblings, revision: revision, into: gen)
    }

    private func publishLimitHint(_ snap: StoreSnapshot) {
        guard let limitHints else { return }
        limitHints.planFullRevision = Self.isPlanFull(snap) ? snap.revision : nil
    }

    /// The free plan is full in `snap` and no valid synced licence lifts it (StoreKit is asked separately).
    public static func isPlanFull(_ snap: StoreSnapshot) -> Bool {
        !ItemLimit.allows(.create, snapshot: snap, isPro: false)
            && ItemLimit.validLicense(in: snap, keys: LicenseKeys.production) == nil
    }

    // MARK: files

    private func generationURL(_ rev: Int64) -> URL { directory.appendingPathComponent("g\(rev)", isDirectory: true) }

    private func generations() -> [Int64] {
        ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? [])
            .compactMap { $0.hasPrefix("g") ? Int64($0.dropFirst()) : nil }
    }

    /// 0 only when CURRENT does not exist (ENOENT) and no generation exists. Any other read error, or a
    /// missing CURRENT next to existing generations, throws, so a failed read is never taken for an empty
    /// vault (which the next commit would overwrite).
    func currentRevision() throws -> Int64 {
        let path = directory.appendingPathComponent("CURRENT").path
        let fd = Darwin.open(path, O_RDONLY)
        if fd < 0 {
            let err = errno
            guard err == ENOENT else { throw LocalStoreError.io("CURRENT: errno \(err)") }
            if !generations().isEmpty { throw LocalStoreError.corrupt("CURRENT missing but generations exist") }
            return 0
        }
        defer { close(fd) }
        var buf = [UInt8](repeating: 0, count: 32)
        let n = Darwin.read(fd, &buf, buf.count)
        guard n > 0, let s = String(bytes: buf[0..<n], encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let rev = Int64(s), rev > 0 else { throw LocalStoreError.corrupt("CURRENT") }
        return rev
    }

    private func readFile(_ url: URL) throws -> [UInt8] {
        guard let d = FileManager.default.contents(atPath: url.path) else { throw LocalStoreError.io("missing \(url.lastPathComponent)") }
        return Array(d)
    }


    private func read(revision rev: Int64) throws -> StoreSnapshot {
        let gen = generationURL(rev)
        let state = try CanonicalJSON.parse(try open(try readFile(gen.appendingPathComponent("state.blob")), aad: Self.stateAAD + "\(rev)"))
        guard case .object(let o) = state, o["revision"] == .int(rev), case .array(let items)? = o["items"],
              case .object(let meta)? = o["meta"], let sync = o["sync"] else { throw LocalStoreError.corrupt("state") }
        afterStateRead?(rev)
        var records: [String: JSONValue] = [:]
        for entry in items {
            guard case .object(let e) = entry, case .string(let id)? = e["id"], case .string(let file)? = e["file"],
                  !file.contains("/") else { throw LocalStoreError.corrupt("index") }
            let plain = try open(try readFile(gen.appendingPathComponent(file)), aad: Self.itemAAD + "\(rev)|" + id)
            records[id] = try CanonicalJSON.parse(plain)
        }
        return StoreSnapshot(records: records, meta: try meta.mapValues(Self.decodeMeta),
                             sync: sync == .null ? nil : try Self.decodeSync(sync), revision: rev,
                             shares: o["shares"] == .null ? nil : o["shares"],
                             collectionsMigrated: o["collections_migrated"] == .bool(true),
                             keptIdentity: Self.decodeKept(o["kept_identity"]), bases: Self.decodeBases(o),
                             siblings: Self.decodeSiblings(o))
    }

    /// The decrypted top-level state object of generation `rev`, exactly as stored (tests check which keys a build
    /// writes; `read` is what loads a store).
    func stateObject(revision rev: Int64) throws -> [String: JSONValue] {
        let blob = try readFile(generationURL(rev).appendingPathComponent("state.blob"))
        guard case .object(let o) = try CanonicalJSON.parse(try open(blob, aad: Self.stateAAD + "\(rev)")) else {
            throw LocalStoreError.corrupt("state")
        }
        return o
    }

    /// The sync base stores of a state (missing in states written before field merge, or by an older build: none).
    /// Kept raw: `SyncBases` reads them fail-soft, so a damaged store never stops the vault from loading.
    static func decodeBases(_ o: [String: JSONValue]) -> SyncBaseStores {
        var out = SyncBaseStores()
        if let own = o["sync_bases"], own != .null { out.own = own }
        if case .object(let shares)? = o["share_sync_bases"] { out.shares = shares.filter { $0.value != .null } }
        return out
    }

    static func decodeSiblings(_ o: [String: JSONValue]) -> SyncSiblingStores {
        var result = SyncSiblingStores(own: o["sync_siblings"])
        if case .object(let shares)? = o["share_sync_siblings"] { result.shares = shares }
        return result
    }

    /// Writes a new file with its protection class and flushes it to stable storage (F_FULLFSYNC). With
    /// `flushDriveCache` false it is only fsynced (handed to the drive): the caller then must F_FULLFSYNC once
    /// afterwards (`writeGeneration` does, on the generation folder) before anything depends on the file.
    private func writeFileSynced(_ bytes: [UInt8], to url: URL, flushDriveCache: Bool = true) throws {
        let fd = Darwin.open(url.path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        guard fd >= 0 else { throw LocalStoreError.io("create \(url.lastPathComponent)") }
        defer { close(fd) }
        var off = 0
        while off < bytes.count {
            let w = bytes[off...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            guard w > 0 else { throw LocalStoreError.io("write \(url.lastPathComponent)") }
            off += w
        }
        // The protection class is set before the sync, so the sync covers it too.
        do {
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                                                  ofItemAtPath: url.path)
        } catch { throw LocalStoreError.io("protect \(url.lastPathComponent)") }
        if flushDriveCache {
            try fullSync(fd, url.lastPathComponent)
        } else if fsync(fd) != 0 {
            throw LocalStoreError.io("sync \(url.lastPathComponent)")
        }
    }

    /// F_FULLFSYNC calls (drive-cache flushes) so far: tests check a commit's count stays the same whatever the item
    /// count.
    private(set) var driveCacheFlushes = 0

    private func fullSync(_ fd: Int32, _ what: String) throws {
        driveCacheFlushes += 1
        if fcntl(fd, F_FULLFSYNC) != 0 && fsync(fd) != 0 { throw LocalStoreError.io("sync \(what)") }
    }

    /// Tests only: returns true to make the sync of that directory fail (nil in the app).
    var directorySyncFault: ((URL) -> Bool)?

    private func syncDirectory(_ url: URL) throws {
        if directorySyncFault?(url) == true { throw LocalStoreError.io("sync \(url.lastPathComponent)") }
        let fd = Darwin.open(url.path, O_RDONLY)
        guard fd >= 0 else { throw LocalStoreError.io("open dir \(url.lastPathComponent)") }
        defer { close(fd) }
        try fullSync(fd, url.lastPathComponent)
    }

    /// Temp file in the same directory, full sync, rename over the target, sync the directory. `renamed` runs
    /// right after the rename, before the directory sync.
    private func writeDurably(_ bytes: [UInt8], to url: URL, renamed: () -> Void = {}) throws {
        let dir = url.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        do {
            try writeFileSynced(bytes, to: tmp)
            guard rename(tmp.path, url.path) == 0 else { throw LocalStoreError.io("rename \(url.lastPathComponent)") }
            renamed()
            try syncDirectory(dir)
        } catch { try? FileManager.default.removeItem(at: tmp); throw error }
    }

    private func prune(keepingFrom oldest: Int64, current: Int64) {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: directory.path) else { return }
        for name in names {
            var drop = name.hasPrefix("tmp-")
            if name.hasPrefix("g"), let n = Int64(name.dropFirst()) { drop = n < oldest || n > current }
            if drop { try? fm.removeItem(at: directory.appendingPathComponent(name)) }
        }
    }

    private func withFileLock<T>(_ body: () throws -> T) throws -> T {
        let path = directory.appendingPathComponent(".lock").path
        let fd = Darwin.open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { throw LocalStoreError.io("lock") }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw LocalStoreError.io("lock") }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    // MARK: crypto

    private func seal(_ plain: [UInt8], aad: String) throws -> [UInt8] {
        try SealedBlob.seal(plain, key: key, aad: aad, random: random)
    }

    private func open(_ blob: [UInt8], aad: String) throws -> [UInt8] {
        guard blob.count >= SealedBlob.minimumLength else { throw LocalStoreError.corrupt("blob") }
        do { return try SealedBlob.open(blob, key: key, aad: aad) }
        catch { throw LocalStoreError.corrupt("authentication") }
    }

    // MARK: state encoding (CanonicalJSON, never Foundation JSON)

    private static func optStr(_ s: String?) -> JSONValue { s.map { .string($0) } ?? .null }
    private static func optInt(_ n: Int64?) -> JSONValue { n.map { .int($0) } ?? .null }
    private static func ints(_ d: [String: Int64]) -> JSONValue { .object(d.mapValues { .int($0) }) }
    private static func b64(_ b: [UInt8]) -> JSONValue { .string(Base64.encode(b)) }

    static func encodeMeta(_ m: SyncMeta) -> JSONValue {
        .object(["digest": optStr(m.digest), "body": optStr(m.body), "updated_at": optInt(m.updatedAt),
                 "vv": ints(m.vv), "deleted": .bool(m.deleted), "deleted_at": optInt(m.deletedAt)])
    }

    static func encodeSync(_ s: SyncGroupState) -> JSONValue {
        guard case .object(var o) = encodeSyncBase(s) else { return encodeSyncBase(s) }
        // Rollback witnesses (2026-10-29): written only when not default, so an unaffected state is unchanged.
        if !s.peerGenerations.isEmpty { o["peer_generations"] = ints(s.peerGenerations) }
        if s.rollbackSuspected != 0 { o["rollback_suspected"] = .int(s.rollbackSuspected) }
        if !s.witnessPeers.isEmpty { o["witness_peers"] = .array(s.witnessPeers.map { .string($0) }) }
        if !s.witnessCounters.isEmpty { o["witness_counters"] = ints(s.witnessCounters) }
        if s.generationOffset != 0 { o["generation_offset"] = .int(s.generationOffset) }
        if !s.attachmentPeers.isEmpty { o["attachment_peers"] = .array(s.attachmentPeers.map { .string($0) }) }
        // Workstream 6: per-device last-synced times (desktop `peer_synced_at`), local only, written when not empty.
        if !s.peerSyncedAt.isEmpty { o["peer_synced_at"] = ints(s.peerSyncedAt) }
        // Personal collections (sub-plan 07): Wi-Fi peers that read collection states, written when not empty.
        if !s.collectionPeers.isEmpty { o["collection_peers"] = .array(s.collectionPeers.map { .string($0) }) }
        // Wi-Fi peers that read the emergency access plan (sub-plan 08, desktop `heir_peers`): only when not empty.
        if !s.heirPeers.isEmpty { o["heir_peers"] = .array(s.heirPeers.map { .string($0) }) }
        // Removal v2 (desktop `removals`, `rekey_peers`): kept removal records and the Wi-Fi peers that read them, and
        // the phone's paired host's `seen_epoch` (it has no `lan_peers` entry). Each only when not empty.
        if !s.removals.isEmpty { o["removals"] = .array(s.removals.map { .string($0) }) }
        if !s.rekeyPeers.isEmpty { o["rekey_peers"] = .array(s.rekeyPeers.map { .string($0) }) }
        if !s.hostSeenEpoch.isEmpty { o["host_seen_epoch"] = ints(s.hostSeenEpoch) }
        // A removed Wi-Fi peer still holds the key (desktop `lan_removed`): written only when true, like the desktop.
        if s.lanRemoved { o["lan_removed"] = .bool(true) }
        // Removal fix wave (desktop `record_signers`, `rotation_note`, `note_bound`, `cloud_lag_since`): the pinned
        // record-signing keys, the held rotation note and whether it came with its key, the cloud-lag start time.
        // Each only when not default.
        if !s.recordSigners.isEmpty { o["record_signers"] = .object(s.recordSigners.mapValues { .string($0) }) }
        if let note = s.rotationNote { o["rotation_note"] = b64(note) }
        if s.noteBound { o["note_bound"] = .bool(true) }
        if s.cloudLagSince != 0 { o["cloud_lag_since"] = .int(s.cloudLagSince) }
        // Wi-Fi peers that read custom item icon states (desktop `icon_peers`): only when not empty.
        if !s.iconPeers.isEmpty { o["icon_peers"] = .array(s.iconPeers.map { .string($0) }) }
        return .object(o)
    }

    private static func encodeSyncBase(_ s: SyncGroupState) -> JSONValue {
        .object(["group_id": .string(s.groupID), "epoch": .int(s.epoch), "key": b64(s.key),
                 "device_id": .string(s.identity.deviceID), "signing": b64(s.identity.signingPrivateKey),
                 "exchange": b64(s.identity.exchangePrivateKey), "install_id": .string(s.installID),
                 "has_folder": .bool(s.hasFolder), "last_seen": ints(s.lastSeen),
                 "peer_digests": .object(s.peerDigests.mapValues { .string($0) }),
                 "members_epoch": .int(s.membersEpoch), "members": .array(s.members.map { .string($0) }),
                 "keyring": s.keyring.map(b64) ?? .null, "own_counter": .int(s.ownCounter),
                 "view_signers": .object(s.viewSigners.mapValues { .string($0) }),
                 "lan_peers": .array(s.lanPeers.map(\.json)),
                 "unacked_members": .array(s.unackedMembers.map { .string($0) })])
    }

    private struct Fields {
        let o: [String: JSONValue]
        init(_ v: JSONValue) throws { guard case .object(let o) = v else { throw LocalStoreError.corrupt("state") }; self.o = o }
        func str(_ k: String) throws -> String { guard case .string(let s)? = o[k] else { throw LocalStoreError.corrupt(k) }; return s }
        func optStr(_ k: String) throws -> String? { o[k] == .null ? nil : try str(k) }
        func int(_ k: String) throws -> Int64 { guard case .int(let n)? = o[k] else { throw LocalStoreError.corrupt(k) }; return n }
        func optInt(_ k: String) throws -> Int64? { o[k] == .null ? nil : try int(k) }
        func bool(_ k: String) throws -> Bool { guard case .bool(let b)? = o[k] else { throw LocalStoreError.corrupt(k) }; return b }
        func bytes(_ k: String) throws -> [UInt8] {
            do { return try Base64.decodeStrict(try str(k)) } catch { throw LocalStoreError.corrupt(k) }
        }
        func dict(_ k: String) throws -> [String: JSONValue] { guard case .object(let d)? = o[k] else { throw LocalStoreError.corrupt(k) }; return d }
        func ints(_ k: String) throws -> [String: Int64] {
            try dict(k).mapValues { guard case .int(let n) = $0 else { throw LocalStoreError.corrupt(k) }; return n }
        }
    }

    static func decodeMeta(_ v: JSONValue) throws -> SyncMeta {
        let f = try Fields(v)
        return SyncMeta(digest: try f.optStr("digest"), body: try f.optStr("body"), updatedAt: try f.optInt("updated_at"),
                        vv: try f.ints("vv"), deleted: try f.bool("deleted"), deletedAt: try f.optInt("deleted_at"))
    }

    /// The stored kept identity; absent, null or not valid is none (it is only ever reused, never needed: a vault
    /// must still open without it, and the next join then makes a new identity).
    static func decodeKept(_ v: JSONValue?) -> KeptIdentity? {
        guard let v, v != .null else { return nil }
        return try? KeptIdentity(json: v)
    }

    static func decodeSync(_ v: JSONValue) throws -> SyncGroupState {
        let f = try Fields(v)
        let identity = try DeviceIdentity(deviceID: try f.str("device_id"), signingPrivate: try f.bytes("signing"),
                                          exchangePrivate: try f.bytes("exchange"))
        guard case .array(let members)? = f.o["members"] else { throw LocalStoreError.corrupt("members") }
        // Pinned view signing keys (audit M-7); absent in states stored before the pins existed.
        let signers: [String: String] = f.o["view_signers"] == nil ? [:] : try f.dict("view_signers").mapValues { v -> String in
            guard case .string(let s) = v else { throw LocalStoreError.corrupt("view_signers") }; return s
        }
        // Pinned LAN peers (Mac host); absent in states stored before the field existed.
        let lanPeers: [LanPeer]
        switch f.o["lan_peers"] {
        case nil: lanPeers = []
        case .array(let a)?:
            do { lanPeers = try a.map(LanPeer.init(json:)) } catch { throw LocalStoreError.corrupt("lan_peers") }
        default: throw LocalStoreError.corrupt("lan_peers")
        }
        // Members awaiting the user's confirmation (audit M10); absent in states stored before the field existed.
        let unacked: [String]
        switch f.o["unacked_members"] {
        case nil: unacked = []
        case .array(let a)?:
            unacked = try a.map { guard case .string(let s) = $0 else { throw LocalStoreError.corrupt("unacked_members") }; return s }
        default: throw LocalStoreError.corrupt("unacked_members")
        }
        // Rollback witnesses (2026-10-29); every key is absent in older states (defaults), validated like the desktop.
        func generations(_ key: String) throws -> [String: Int64] {
            guard f.o[key] != nil else { return [:] }
            let d = try f.ints(key)
            guard d.count <= 64, d.allSatisfy({ Identifier.isValid($0.key) && (0...Witness.maxGeneration).contains($0.value) }) else {
                throw LocalStoreError.corrupt(key)
            }
            return d
        }
        let peerGenerations = try generations("peer_generations")
        let witnessCounters = try generations("witness_counters")
        let suspected: Int64 = f.o["rollback_suspected"] == nil ? 0 : try f.int("rollback_suspected")
        guard (0...Witness.maxGeneration).contains(suspected) else { throw LocalStoreError.corrupt("rollback_suspected") }
        let offset: Int64 = f.o["generation_offset"] == nil ? 0 : try f.int("generation_offset")
        guard offset >= 0 else { throw LocalStoreError.corrupt("generation_offset") }
        let attachmentPeers: [String]
        switch f.o["attachment_peers"] {
        case nil: attachmentPeers = []
        case .array(let a)?:
            attachmentPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("attachment_peers") }
                return s
            }
            guard attachmentPeers.count <= 64, Set(attachmentPeers).count == attachmentPeers.count else {
                throw LocalStoreError.corrupt("attachment_peers")
            }
        default: throw LocalStoreError.corrupt("attachment_peers")
        }
        // Per-device last-synced times (workstream 6); absent in older states. Validated like the desktop.
        let peerSyncedAt: [String: Int64]
        if f.o["peer_synced_at"] == nil {
            peerSyncedAt = [:]
        } else {
            peerSyncedAt = try f.ints("peer_synced_at")
            guard peerSyncedAt.count <= SyncGroupState.maxPeerSyncedAt, peerSyncedAt.allSatisfy({
                Identifier.isValid($0.key) && (0...SyncGroupState.maxSyncedAtValue).contains($0.value)
            }) else { throw LocalStoreError.corrupt("peer_synced_at") }
        }
        // Wi-Fi peers that read personal collection states (sub-plan 07); absent in older states. Validated like the
        // desktop (`collection_peers`: unique valid ids, at most 64).
        let collectionPeers: [String]
        switch f.o["collection_peers"] {
        case nil: collectionPeers = []
        case .array(let a)?:
            collectionPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("collection_peers") }
                return s
            }
            guard collectionPeers.count <= 64, Set(collectionPeers).count == collectionPeers.count else {
                throw LocalStoreError.corrupt("collection_peers")
            }
        default: throw LocalStoreError.corrupt("collection_peers")
        }
        let heirPeers: [String]
        switch f.o["heir_peers"] {
        case nil: heirPeers = []
        case .array(let a)?:
            heirPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("heir_peers") }
                return s
            }
            guard heirPeers.count <= 64, Set(heirPeers).count == heirPeers.count else {
                throw LocalStoreError.corrupt("heir_peers")
            }
        default: throw LocalStoreError.corrupt("heir_peers")
        }
        let witnessPeers: [String]
        switch f.o["witness_peers"] {
        case nil: witnessPeers = []
        case .array(let a)?:
            witnessPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("witness_peers") }
                return s
            }
            guard witnessPeers.count <= 64, Set(witnessPeers).count == witnessPeers.count else {
                throw LocalStoreError.corrupt("witness_peers")
            }
        default: throw LocalStoreError.corrupt("witness_peers")
        }
        // Removal v2 (Task 9): absent in older states. Records are kept as stored (each is verified where it is used);
        // bounded like the desktop (`removals` at most `RemovalRecords.maxRecords`, `rekey_peers` unique valid ids).
        let removals: [String]
        switch f.o["removals"] {
        case nil: removals = []
        case .array(let a)?:
            removals = try a.map {
                guard case .string(let s) = $0, !s.isEmpty, s.utf8.count <= 4 * ((RemovalRecords.maxRecordBytes + 2) / 3) else {
                    throw LocalStoreError.corrupt("removals")
                }
                return s
            }
            guard removals.count <= RemovalRecords.maxRecords else { throw LocalStoreError.corrupt("removals") }
        default: throw LocalStoreError.corrupt("removals")
        }
        let rekeyPeers: [String]
        switch f.o["rekey_peers"] {
        case nil: rekeyPeers = []
        case .array(let a)?:
            rekeyPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("rekey_peers") }
                return s
            }
            guard rekeyPeers.count <= 64, Set(rekeyPeers).count == rekeyPeers.count else {
                throw LocalStoreError.corrupt("rekey_peers")
            }
        default: throw LocalStoreError.corrupt("rekey_peers")
        }
        let hostSeenEpoch: [String: Int64]
        if f.o["host_seen_epoch"] == nil {
            hostSeenEpoch = [:]
        } else {
            hostSeenEpoch = try f.ints("host_seen_epoch")
            guard hostSeenEpoch.count <= 1, hostSeenEpoch.allSatisfy({
                Identifier.isValid($0.key) && (1...VersionVector.maxCounter).contains($0.value)
            }) else { throw LocalStoreError.corrupt("host_seen_epoch") }
        }
        let lanRemoved: Bool
        switch f.o["lan_removed"] {
        case nil: lanRemoved = false
        case .bool(let b)?: lanRemoved = b
        default: throw LocalStoreError.corrupt("lan_removed")
        }
        // Removal fix wave: absent in older states; validated like the desktop (`vault_bridge_state`).
        let recordSigners: [String: String]
        if f.o["record_signers"] == nil {
            recordSigners = [:]
        } else {
            recordSigners = try f.dict("record_signers").mapValues { v -> String in
                guard case .string(let k) = v, let raw = try? Base64.decodeStrict(k), raw.count == 32 else {
                    throw LocalStoreError.corrupt("record_signers")
                }
                return k
            }
            guard recordSigners.count <= RemovalRecords.maxRecordSigners, recordSigners.keys.allSatisfy(Identifier.isValid) else {
                throw LocalStoreError.corrupt("record_signers")
            }
        }
        var rotationNote: [UInt8]?
        if f.o["rotation_note"] != nil {
            let note = try f.bytes("rotation_note")
            guard (1...RotationNote.maxBytes).contains(note.count) else { throw LocalStoreError.corrupt("rotation_note") }
            rotationNote = note
        }
        let noteBound: Bool
        switch f.o["note_bound"] {
        case nil: noteBound = false
        case .bool(let b)?: noteBound = b
        default: throw LocalStoreError.corrupt("note_bound")
        }
        var cloudLagSince: Int64 = 0
        if f.o["cloud_lag_since"] != nil {
            cloudLagSince = try f.int("cloud_lag_since")
            guard (0...SyncGroupState.maxSyncedAtValue).contains(cloudLagSince) else {
                throw LocalStoreError.corrupt("cloud_lag_since")
            }
        }
        // Wi-Fi peers that read custom item icon states (contract 2026-11-30 I4); absent in older states. Validated
        // like `collection_peers`.
        let iconPeers: [String]
        switch f.o["icon_peers"] {
        case nil: iconPeers = []
        case .array(let a)?:
            iconPeers = try a.map {
                guard case .string(let s) = $0, Identifier.isValid(s) else { throw LocalStoreError.corrupt("icon_peers") }
                return s
            }
            guard iconPeers.count <= 64, Set(iconPeers).count == iconPeers.count else {
                throw LocalStoreError.corrupt("icon_peers")
            }
        default: throw LocalStoreError.corrupt("icon_peers")
        }
        return SyncGroupState(
            groupID: try f.str("group_id"), epoch: try f.int("epoch"), key: try f.bytes("key"), identity: identity,
            installID: try f.str("install_id"), hasFolder: try f.bool("has_folder"), lastSeen: try f.ints("last_seen"),
            peerDigests: try f.dict("peer_digests").mapValues { guard case .string(let s) = $0 else { throw LocalStoreError.corrupt("peer_digests") }; return s },
            membersEpoch: try f.int("members_epoch"),
            members: try members.map { guard case .string(let s) = $0 else { throw LocalStoreError.corrupt("members") }; return s },
            keyring: f.o["keyring"] == .null ? nil : try f.bytes("keyring"), ownCounter: try f.int("own_counter"),
            viewSigners: signers, lanPeers: lanPeers, unackedMembers: unacked,
            peerGenerations: peerGenerations, rollbackSuspected: suspected, witnessPeers: witnessPeers.sorted(),
            witnessCounters: witnessCounters, generationOffset: offset, attachmentPeers: attachmentPeers.sorted(),
            peerSyncedAt: peerSyncedAt, collectionPeers: collectionPeers.sorted(), heirPeers: heirPeers.sorted(),
            removals: removals, rekeyPeers: rekeyPeers.sorted(), hostSeenEpoch: hostSeenEpoch, lanRemoved: lanRemoved,
            recordSigners: recordSigners, rotationNote: rotationNote, noteBound: noteBound, cloudLagSince: cloudLagSince,
            iconPeers: iconPeers.sorted())
    }
}

/// `nonce(12) || AES-256-GCM(ciphertext || tag)` with a string AAD: the blob format of `LocalStore` and
/// `SafariInbox`.
public enum SealedBlob {
    /// Nonce plus tag: anything shorter cannot be a sealed blob.
    public static let minimumLength = 28

    public static func seal(_ plain: [UInt8], key: [UInt8], aad: String, random: any RandomSource) throws -> [UInt8] {
        let nonce = random.bytes(count: 12)
        return nonce + (try CryptoBox.sealGCM(key: key, nonce: nonce, plaintext: plain, aad: Array(aad.utf8)))
    }

    /// Throws `CryptoBoxError` when the blob is too short, the key is not 32 bytes, or it does not authenticate.
    public static func open(_ blob: [UInt8], key: [UInt8], aad: String) throws -> [UInt8] {
        guard blob.count >= minimumLength else { throw CryptoBoxError.authenticationFailed }
        return try CryptoBox.openGCM(key: key, nonce: Array(blob[0..<12]), ciphertext: Array(blob[12...]), aad: Array(aad.utf8))
    }
}
