import XCTest
import CryptoKit
import LGKCore
@testable import AppShared

final class FixedRandom: RandomSource, @unchecked Sendable {
    /// Deterministic, non-repeating: SHA-256 of a running counter.
    private var n: UInt64 = 0
    private let lock = NSLock()
    func bytes(count: Int) -> [UInt8] {
        lock.withLock {
            var out: [UInt8] = []
            while out.count < count {
                n += 1
                out += Array(SHA256.hash(data: withUnsafeBytes(of: n.bigEndian) { Data($0) }))
            }
            return Array(out.prefix(count))
        }
    }
}

final class LocalStoreTests: XCTestCase {
    var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    static let secretPassword = "hunter2-very-secret"

    func sampleChange(base: Int64) throws -> StoreChange {
        let w1 = try CanonicalJSON.parse(Array(#"{"ns":"login","record":{"id":"a1","password":"\#(Self.secretPassword)","price":100.0,"big":1e+16,"n":3,"updated_at":7}}"#.utf8))
        let w2 = try CanonicalJSON.parse(Array(#"{"ns":"note","record":{"id":"b2","text":"héllo ☃","updated_at":9}}"#.utf8))
        let identity = try DeviceIdentity.generate(deviceID: "phone-1", random: FixedRandom())
        let sync = SyncGroupState(groupID: "grp", epoch: 2, key: Array(repeating: 7, count: 32), identity: identity,
                                  installID: "inst", hasFolder: true, lastSeen: ["desk": 4], peerDigests: ["desk": "ab"],
                                  membersEpoch: 1, members: ["desk", "phone-1"], keyring: [1, 2, 3], ownCounter: 5,
                                  viewSigners: ["desk": "ZGVzay1zaWduaW5nLWtleQ==", "phone-1": "cGhvbmUta2V5"])
        return StoreChange(baseRevision: base, records: ["a1": w1, "b2": w2],
                           meta: ["a1": try SyncMeta.live(w1, vv: ["phone-1": 1]), "gone": .tomb(vv: ["desk": 2], deletedAt: 50)],
                           sync: sync)
    }

    /// As on Android: once CURRENT has been renamed, a failed directory sync after it still counts as a committed
    /// save (the previous generation is kept); a failed sync before the rename fails the commit and changes nothing.
    func test_directory_sync_failure_after_publish_still_commits() throws {
        let store = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        store.limitHints = nil
        try store.commit(sampleChange(base: 0))
        let vault = dir.standardizedFileURL.path
        var vaultSyncs = 0
        store.directorySyncFault = { url in
            guard url.standardizedFileURL.path == vault else { return false }
            vaultSyncs += 1
            return vaultSyncs == 2 // the first runs before CURRENT moves, the second right after
        }
        XCTAssertNoThrow(try store.commit(sampleChange(base: 1)))
        XCTAssertEqual(vaultSyncs, 2)
        store.directorySyncFault = nil
        let reopened = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        XCTAssertEqual(try reopened.load().revision, 2)
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appendingPathComponent("g1").path), "previous generation kept")
    }

    func test_directory_sync_failure_before_publish_fails_the_commit() throws {
        let store = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        store.limitHints = nil
        try store.commit(sampleChange(base: 0))
        let vault = dir.standardizedFileURL.path
        store.directorySyncFault = { $0.standardizedFileURL.path == vault }
        XCTAssertThrowsError(try store.commit(sampleChange(base: 1)))
        store.directorySyncFault = nil
        let reopened = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        XCTAssertEqual(try reopened.load().revision, 1)
    }

    /// 2026-11-25: every item blob was flushed with its own F_FULLFSYNC (about 4 ms each), so a commit of a 500-item
    /// vault took 2.7 s and adding many items to a collection minutes. Each blob is now fsynced and the generation
    /// gets one drive-cache flush before CURRENT moves: the count must not grow with the number of items.
    func test_commit_flushes_the_drive_cache_a_fixed_number_of_times_whatever_the_item_count() throws {
        let store = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        store.limitHints = nil
        func notes(_ n: Int) -> [String: JSONValue] {
            Dictionary(uniqueKeysWithValues: (0..<n).map { i in
                ("n\(i)", .object(["ns": .string("item"), "record": .object(["id": .string("n\(i)"), "kind": .string("note")])]))
            })
        }
        var flushes = store.driveCacheFlushes
        try store.commit(StoreChange(baseRevision: 0, records: notes(2), meta: [:], sync: nil))
        let small = store.driveCacheFlushes - flushes
        flushes = store.driveCacheFlushes
        try store.commit(StoreChange(baseRevision: 1, records: notes(500), meta: [:], sync: nil))
        XCTAssertEqual(store.driveCacheFlushes - flushes, small, "one flush per generation, not one per item")
        XCTAssertLessThanOrEqual(small, 4)
        let reopened = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        XCTAssertEqual(try reopened.load().records, notes(500))
        XCTAssertEqual(try reopened.load().revision, 2)
    }

    func test_commit_publishes_plan_full_hint() throws {
        let hints = AppSettings(defaults: UserDefaults(suiteName: "hint-\(UUID().uuidString)")!)
        let store = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        store.limitHints = hints
        func note(_ i: Int) -> JSONValue {
            .object(["ns": .string("item"), "record": .object(["id": .string("n\(i)"), "kind": .string("note")])])
        }
        var records: [String: JSONValue] = [:]
        let last = ItemLimit.freeItems - 1
        for i in 0..<last { records["n\(i)"] = note(i) }
        try store.commit(StoreChange(baseRevision: 0, records: records, meta: [:], sync: nil))
        XCTAssertNil(hints.planFullRevision, "room left")
        records["n\(last)"] = note(last)
        try store.commit(StoreChange(baseRevision: 1, records: records, meta: [:], sync: nil))
        XCTAssertEqual(hints.planFullRevision, 2)
        XCTAssertEqual(LocalStore.committedRevision(directory: dir), 2, "readable before unlock (plain CURRENT)")
        records["n\(last)"] = nil
        try store.commit(StoreChange(baseRevision: 2, records: records, meta: [:], sync: nil))
        XCTAssertNil(hints.planFullRevision)
        XCTAssertNil(LocalStore.committedRevision(directory: dir.appendingPathComponent("missing")))
    }

    /// Items waiting for Pro (contract 2026-12-01): a waiting-list save with no store commit republishes through the
    /// same path a commit uses (Safari index, then `onCommit`), with the snapshot given, and commits nothing.
    func test_republish_uses_the_after_commit_path() throws {
        let store = try LocalStore(directory: dir, key: Array(repeating: 9, count: 32), random: FixedRandom())
        let index = RecordingSafariIndexPublisher()
        let commits = RecordingSafariIndexPublisher()
        store.safariIndex = index
        store.onCommit = { snap in commits.publish(snap) }
        try store.commit(try sampleChange(base: 0))
        XCTAssertEqual(index.published.map(\.revision), [1])
        XCTAssertEqual(commits.published.map(\.revision), [1])
        store.republish(try store.load())
        XCTAssertEqual(index.published.map(\.revision), [1, 1])
        XCTAssertEqual(commits.published.map(\.revision), [1, 1])
        XCTAssertEqual(try store.load().revision, 1)
    }

    func test_store_round_trip() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault, random: FixedRandom())
        XCTAssertEqual(try store.load(), StoreSnapshot())
        let change = try sampleChange(base: 0)
        try store.commit(change)

        let reopened = try LocalStore.open(directory: dir, vault: vault)
        let snap = try reopened.load()
        XCTAssertEqual(snap.revision, 1)
        XCTAssertEqual(snap.records, change.records)
        XCTAssertEqual(snap.meta, change.meta)
        XCTAssertEqual(snap.sync, change.sync)
        // Byte-identical republish: floats stay floats.
        XCTAssertEqual(try CanonicalJSON.encode(snap.records["a1"]!, dialect: .utf8),
                       try CanonicalJSON.encode(change.records["a1"]!, dialect: .utf8))

        // Stale base is refused and leaves the store untouched.
        XCTAssertThrowsError(try store.commit(StoreChange(baseRevision: 0, records: [:], meta: [:], sync: nil)))
        XCTAssertEqual(try store.load(), snap)

        // Next commit replaces everything; only two generations remain on disk.
        try store.commit(StoreChange(baseRevision: 1, records: [:], meta: [:], sync: nil))
        try store.commit(StoreChange(baseRevision: 2, records: ["b2": change.records["b2"]!], meta: [:], sync: nil))
        let last = try store.load()
        XCTAssertEqual(last.revision, 3)
        XCTAssertEqual(Array(last.records.keys), ["b2"])
        XCTAssertNil(last.sync)
        let gens = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix("g") }.sorted()
        XCTAssertEqual(gens, ["g2", "g3"])
    }

    func test_files_are_encrypted_and_tamper_detected() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        let gen = dir.appendingPathComponent("g1")
        for name in try FileManager.default.contentsOfDirectory(atPath: gen.path) {
            let d = try Data(contentsOf: gen.appendingPathComponent(name))
            XCTAssertNil(d.range(of: Data(Self.secretPassword.utf8)), name)
            XCTAssertNil(d.range(of: Data("login".utf8)), name)
        }
        // Swapping item blobs between ids fails authentication.
        let a = try Data(contentsOf: gen.appendingPathComponent("i0.blob"))
        let b = try Data(contentsOf: gen.appendingPathComponent("i1.blob"))
        try b.write(to: gen.appendingPathComponent("i0.blob")); try a.write(to: gen.appendingPathComponent("i1.blob"))
        XCTAssertThrowsError(try store.load())
        // A different local key cannot open the store.
        let other = InMemoryKeychainVault(); try other.write(.localKey, Array(repeating: 9, count: 32))
        XCTAssertThrowsError(try LocalStore.open(directory: dir, vault: other).load())
    }

    func test_uncommitted_generation_is_invisible() throws {
        // Simulates a crash after the new generation was written but before CURRENT moved.
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        let before = try store.load()
        try FileManager.default.copyItem(at: dir.appendingPathComponent("g1"), to: dir.appendingPathComponent("g2"))
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("tmp-x"), withIntermediateDirectories: false)
        XCTAssertEqual(try store.load(), before)
        try store.commit(StoreChange(baseRevision: 1, records: [:], meta: [:], sync: nil))
        XCTAssertEqual(try store.load().records, [:])
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("tmp-x").path))
    }

    /// The AutoFill extension opens the store from the Keychain local key alone: `LocalStore.open` takes
    /// no password and no KDF, reads exactly one Keychain slot, and never writes one.
    func test_extension_store_opens_without_kdf() throws {
        let appVault = InMemoryKeychainVault()
        let app = try LocalStore.bootstrap(directory: dir, vault: appVault)
        try app.commit(try sampleChange(base: 0))

        let extVault = InMemoryKeychainVault()
        try extVault.write(.localKey, try XCTUnwrap(appVault.read(.localKey)))
        let ext = try LocalStore.open(directory: dir, vault: extVault)
        let snap = try ext.load()
        XCTAssertEqual(snap.records.count, 2)
        // Only the stored local key is read: no Argon2id derivation (the old timing check depended on machine speed).
        XCTAssertEqual(extVault.reads, [.localKey])

        let fresh = InMemoryKeychainVault()
        XCTAssertThrowsError(try LocalStore.open(directory: dir, vault: fresh)) {
            XCTAssertEqual($0 as? LocalStoreError, .noLocalKey)
        }
        XCTAssertNil(try fresh.read(.localKey), "open must never create a key")
    }

    func test_nothing_secret_in_user_defaults() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        _ = try store.load()
        let counters = VaultCounterStore(vault: vault)
        try counters.persistHelloCounter(64); try counters.setLastAcceptedCounter(9, peer: "desk")
        let identity = try DeviceIdentity.generate(deviceID: "phone-1", random: FixedRandom())
        // Sync secrets live in the sealed store blob (never in defaults).
        try store.commit(StoreChange(baseRevision: try store.load().revision, records: [:], meta: [:],
                                     sync: SyncGroupState(groupID: "grp", epoch: 3, key: Array(repeating: 5, count: 32),
                                                          identity: identity, installID: "inst", hasFolder: false)))
        try vault.write(.folderBookmark, [6, 6])

        let localKey = try XCTUnwrap(vault.read(.localKey))
        let needles: [Data] = [Data(localKey), Data(Base64.encode(localKey).utf8), Data(Self.secretPassword.utf8),
                               Data(identity.signingPrivateKey), Data(Base64.encode(identity.signingPrivateKey).utf8)]
        // A known non-secret value makes sure the host's own domain exists, so the scan below cannot pass vacuously.
        UserDefaults.standard.set(true, forKey: "probeNonSecret")
        defer { UserDefaults.standard.removeObject(forKey: "probeNonSecret") }
        // Only the app's own persistent domains (the test host's bundle and the app group), not system globals.
        var domains: [[String: Any]] = []
        if let bid = Bundle.main.bundleIdentifier, let d = UserDefaults.standard.persistentDomain(forName: bid) { domains.append(d) }
        if let d = UserDefaults.standard.persistentDomain(forName: AppGroup.identifier) { domains.append(d) }
        if let g = UserDefaults(suiteName: AppGroup.identifier), let d = g.persistentDomain(forName: AppGroup.identifier) { domains.append(d) }
        XCTAssertFalse(domains.isEmpty, "no UserDefaults domain was inspected")
        for domain in domains {
            for (k, v) in domain {
                let lower = k.lowercased()
                for bad in ["localgatekeys", "lgk", "vault", "secret", "password", "localkey", "groupkey", "identity", "keyring", "bookmark", "counter"] {
                    XCTAssertFalse(lower.contains(bad), "UserDefaults key \(k)")
                }
                let blob = (try? PropertyListSerialization.data(fromPropertyList: v, format: .binary, options: 0)) ?? Data("\(v)".utf8)
                for n in needles { XCTAssertNil(blob.range(of: n), "secret under UserDefaults key \(k)") }
            }
        }
    }

    /// Power loss after CURRENT moved but before the new generation reached disk: load falls back to the
    /// newest complete generation, and the next commit based on it succeeds.
    func test_current_pointing_at_missing_generation_falls_back() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        try store.commit(StoreChange(baseRevision: 1, records: [:], meta: [:], sync: nil))
        let g1 = try store.load()
        XCTAssertEqual(g1.revision, 2)
        try Data("3\n".utf8).write(to: dir.appendingPathComponent("CURRENT"))
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("g3"), withIntermediateDirectories: false)
        let snap = try store.load()
        XCTAssertEqual(snap, g1)
        try store.commit(StoreChange(baseRevision: snap.revision, records: [:], meta: [:], sync: nil))
        XCTAssertEqual(try store.load().revision, 4)
        // Nothing readable at all: corrupt, never an empty vault.
        for g in ["g3", "g4"] { try FileManager.default.removeItem(at: dir.appendingPathComponent(g)) }
        XCTAssertThrowsError(try store.load())
    }

    /// Tampering with the current generation is reported, never rolled back to an older generation.
    func test_tampered_current_generation_throws_without_rollback() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        try store.commit(StoreChange(baseRevision: 1, records: ["b2": try sampleChange(base: 0).records["b2"]!], meta: [:], sync: nil))
        let blob = dir.appendingPathComponent("g2/i0.blob")
        var d = try Data(contentsOf: blob); d[d.count - 1] ^= 0x01; try d.write(to: blob)
        XCTAssertThrowsError(try store.load())
        XCTAssertThrowsError(try store.commit(StoreChange(baseRevision: 1, records: [:], meta: [:], sync: nil)))
        XCTAssertThrowsError(try store.commit(StoreChange(baseRevision: 2, records: [:], meta: [:], sync: nil)))
        let gens = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix("g") }.sorted()
        XCTAssertEqual(gens, ["g1", "g2"])
        XCTAssertEqual(try String(contentsOf: dir.appendingPathComponent("CURRENT"), encoding: .ascii), "2\n")
    }

    /// A missing CURRENT next to existing generations is corruption, never an empty vault to overwrite.
    func test_read_racing_a_prune_retries_from_current() throws {
        let store = try LocalStore.bootstrap(directory: dir, vault: InMemoryKeychainVault())
        try store.commit(try sampleChange(base: 0))
        var fired = false
        store.afterStateRead = { rev in
            guard !fired else { return }
            fired = true
            // Two commits land mid-read: CURRENT moves to rev + 2 and generation `rev` is pruned.
            try? store.commit(try! self.sampleChange(base: rev))
            try? store.commit(try! self.sampleChange(base: rev + 1))
        }
        let snap = try store.load()
        XCTAssertTrue(fired)
        XCTAssertEqual(snap.revision, 3)
        XCTAssertEqual(snap.records.count, 2)

        // CURRENT did not move: a missing item blob is damage and still throws.
        store.afterStateRead = nil
        try FileManager.default.removeItem(at: dir.appendingPathComponent("g3/i0.blob"))
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? LocalStoreError, .io("missing i0.blob")) }
    }

    func test_missing_current_with_generations_is_corrupt() throws {
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault)
        try store.commit(try sampleChange(base: 0))
        try FileManager.default.removeItem(at: dir.appendingPathComponent("CURRENT"))
        XCTAssertThrowsError(try store.load()) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("CURRENT missing but generations exist")) }
        XCTAssertThrowsError(try store.commit(StoreChange(baseRevision: 0, records: [:], meta: [:], sync: nil)))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appendingPathComponent("g1/state.blob").path))
    }

    func test_counter_store_and_vault_helpers() throws {
        let vault = InMemoryKeychainVault()
        let counters = VaultCounterStore(vault: vault)
        XCTAssertEqual(try counters.persistedHelloCounter(), 0)
        let source = HelloCounterSource(store: counters, clock: FixedClock())
        let first = try source.nextCounter()
        XCTAssertEqual(try counters.persistedHelloCounter(), first + HelloCounterSource.blockSize - 1)
        try source.acceptInbound(10, peer: "desk")
        XCTAssertThrowsError(try source.acceptInbound(10, peer: "desk"))
        XCTAssertEqual(try VaultCounterStore(vault: vault).lastAcceptedCounter(peer: "desk"), 10)
    }

    // MARK: restored backups

    func excludedFromBackup(_ url: URL) throws -> Bool? {
        try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
    }

    func test_vault_directory_is_excluded_from_backup_at_creation_and_on_every_bootstrap() throws {
        let vault = InMemoryKeychainVault()
        _ = try LocalStore.bootstrap(directory: dir, vault: vault, random: FixedRandom())
        XCTAssertEqual(try excludedFromBackup(dir), true)
        // An older install created the directory without the flag: the next bootstrap sets it.
        var url = dir!
        var values = URLResourceValues(); values.isExcludedFromBackup = false
        try url.setResourceValues(values)
        XCTAssertEqual(try excludedFromBackup(URL(fileURLWithPath: dir.path)), false)
        _ = try LocalStore.bootstrap(directory: URL(fileURLWithPath: dir.path), vault: vault, random: FixedRandom())
        XCTAssertEqual(try excludedFromBackup(URL(fileURLWithPath: dir.path)), true)
    }

    func test_store_files_without_their_key_are_reported_not_overwritten() throws {
        // A backup restored to a new iPhone: the files came back, the device-only Keychain key did not.
        let original = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: original, random: FixedRandom())
        try store.commit(try sampleChange(base: 0))
        let restored = InMemoryKeychainVault()
        XCTAssertThrowsError(try LocalStore.bootstrap(directory: dir, vault: restored, random: FixedRandom())) { e in
            XCTAssertEqual(e as? LocalStoreError, .vaultWithoutKey)
        }
        XCTAssertNil(try restored.read(.localKey), "no new key is made over files it cannot read")
        XCTAssertNotNil(LocalStore.committedRevision(directory: dir), "the files are left for Start fresh")
    }

    func test_empty_or_missing_directory_without_a_key_is_a_first_run() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data().write(to: dir.appendingPathComponent(".lock"))   // a lock file alone holds no vault
        let vault = InMemoryKeychainVault()
        _ = try LocalStore.bootstrap(directory: dir, vault: vault, random: FixedRandom())
        XCTAssertNotNil(try vault.read(.localKey))
    }

    func test_sync_state_lan_peers_round_trip_and_old_states_decode() throws {
        var sync = try XCTUnwrap(try sampleChange(base: 0).sync)
        XCTAssertEqual(try LocalStore.decodeSync(LocalStore.encodeSync(sync)).lanPeers, [])
        sync.lanPeers = [LanPeer(deviceID: "desk", groupID: "grp", name: "Desk PC", endpoint: try LanEndpoint(validating: "192.168.1.4", port: 47821),
                                 signingPublic: Array(repeating: 1, count: 32), exchangePublic: Array(repeating: 2, count: 32), pairedAt: 9),
                         LanPeer(deviceID: "old", groupID: "grp", signingPublic: Array(repeating: 3, count: 32),
                                 exchangePublic: Array(repeating: 4, count: 32), revoked: true)]
        XCTAssertEqual(try LocalStore.decodeSync(LocalStore.encodeSync(sync)), sync)
        // A state stored before the field existed decodes with no LAN peers.
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        o["lan_peers"] = nil
        var old = sync; old.lanPeers = []
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)), old)
        o["lan_peers"] = .array([.string("x")])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("lan_peers")) }
    }

    func test_sync_state_unacked_members_round_trip_and_old_states_decode() throws {
        var sync = try XCTUnwrap(try sampleChange(base: 0).sync)
        sync.unackedMembers = ["c-device"]
        XCTAssertEqual(try LocalStore.decodeSync(LocalStore.encodeSync(sync)), sync)
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        o["unacked_members"] = nil
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)).unackedMembers, [])
        o["unacked_members"] = .string("x")
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("unacked_members")) }
    }

    func test_sync_state_witness_fields_round_trip_only_when_set_and_old_states_decode() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        for k in ["peer_generations", "rollback_suspected", "witness_peers", "witness_counters", "generation_offset"] {
            XCTAssertNil(p[k], k)   // defaults are not written
        }
        var sync = plain
        sync.peerGenerations = ["b-device": 12]; sync.rollbackSuspected = 40
        sync.witnessPeers = ["b-device"]; sync.witnessCounters = ["b-device": 5]; sync.generationOffset = 7
        XCTAssertEqual(try LocalStore.decodeSync(LocalStore.encodeSync(sync)), sync)
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        o["peer_generations"] = .object(["b-device": .int(-1)])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("peer_generations")) }
        o["peer_generations"] = nil
        o["witness_peers"] = .array([.string("bad id")])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("witness_peers")) }
    }

    func test_sync_state_attachment_peers_round_trip_only_when_set() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        XCTAssertNil(p["attachment_peers"])   // default is not written
        var sync = plain
        sync.attachmentPeers = ["b-device", "c-device"]
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        XCTAssertEqual(o["attachment_peers"], .array([.string("b-device"), .string("c-device")]))
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)), sync)
        o["attachment_peers"] = .array([.string("b-device"), .string("b-device")])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("attachment_peers")) }
        o["attachment_peers"] = .string("b-device")
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("attachment_peers")) }
    }

    /// Removal v2 (Task 9): the kept removal records, the Wi-Fi peers that read them, a LAN peer's `seen_epoch` (an
    /// unknown `lan_peers` field, kept in `LanPeer.extras`) and the phone's paired host's `seen_epoch` survive a save;
    /// none is written while empty, and an older state decodes without them.
    func test_sync_state_removal_fields_round_trip_only_when_set() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        for k in ["removals", "rekey_peers", "host_seen_epoch", "lan_removed"] { XCTAssertNil(p[k], k) }
        XCTAssertEqual(try LocalStore.decodeSync(.object(p)), plain)
        var sync = plain
        let record = Base64.encode(Array(repeating: 7, count: 300))
        sync.removals = [record]
        sync.rekeyPeers = ["b-device", "desk"]
        sync.hostSeenEpoch = ["host-pc": 3]
        sync.lanRemoved = true
        sync.lanPeers = [LanPeer(deviceID: "desk", groupID: "grp", signingPublic: Array(repeating: 1, count: 32),
                                 exchangePublic: Array(repeating: 2, count: 32), pairedAt: 9,
                                 extras: [LanRemoval.seenEpochField: .int(2)])]
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        XCTAssertEqual(o["removals"], .array([.string(record)]))
        XCTAssertEqual(o["rekey_peers"], .array([.string("b-device"), .string("desk")]))
        XCTAssertEqual(o["host_seen_epoch"], .object(["host-pc": .int(3)]))
        XCTAssertEqual(o["lan_removed"], .bool(true))
        let back = try LocalStore.decodeSync(.object(o))
        XCTAssertEqual(back, sync)
        XCTAssertEqual(LanRemoval.peerEpoch(back, "desk"), 2)
        XCTAssertEqual(LanRemoval.peerEpoch(back, "host-pc"), 3)
        // Through the sealed store too: a commit and a fresh open keep all of it (the app was killed in between).
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault, random: FixedRandom())
        var change = try sampleChange(base: 0)
        change.sync = sync
        try store.commit(change)
        XCTAssertEqual(try LocalStore.open(directory: dir, vault: vault).load().sync, sync)
        // Bad values are refused like the other fields.
        o["rekey_peers"] = .array([.string("desk"), .string("desk")])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("rekey_peers")) }
        o["rekey_peers"] = nil
        o["removals"] = .array([.int(1)])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("removals")) }
        o["removals"] = nil
        o["host_seen_epoch"] = .object(["host-pc": .int(0)])
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("host_seen_epoch")) }
        o["host_seen_epoch"] = nil
        o["lan_removed"] = .int(1)
        XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("lan_removed")) }
    }

    /// Removal fix wave (desktop `record_signers`, `rotation_note`, `note_bound`, `cloud_lag_since`): written only when
    /// not default, kept by a save and a fresh open, an older state decodes without them, bad values are refused.
    func test_sync_state_fix_wave_fields_round_trip_only_when_set() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        for k in ["record_signers", "rotation_note", "note_bound", "cloud_lag_since"] { XCTAssertNil(p[k], k) }
        XCTAssertEqual(try LocalStore.decodeSync(.object(p)), plain)
        var sync = plain
        let pinned = Base64.encode(Array(repeating: 3, count: 32))
        let note = Array("a rotation note".utf8)
        sync.recordSigners = ["desk": pinned]
        sync.rotationNote = note
        sync.noteBound = true
        sync.cloudLagSince = 1_790_000_000
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        XCTAssertEqual(o["record_signers"], .object(["desk": .string(pinned)]))
        XCTAssertEqual(o["rotation_note"], .string(Base64.encode(note)))
        XCTAssertEqual(o["note_bound"], .bool(true))
        XCTAssertEqual(o["cloud_lag_since"], .int(1_790_000_000))
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)), sync)
        let vault = InMemoryKeychainVault()
        let store = try LocalStore.bootstrap(directory: dir, vault: vault, random: FixedRandom())
        var change = try sampleChange(base: 0)
        change.sync = sync
        try store.commit(change)
        XCTAssertEqual(try LocalStore.open(directory: dir, vault: vault).load().sync, sync)
        func refused(_ key: String, _ value: JSONValue) {
            var bad = o
            bad[key] = value
            XCTAssertThrowsError(try LocalStore.decodeSync(.object(bad)), "\(key): \(value)") {
                XCTAssertEqual($0 as? LocalStoreError, .corrupt(key))
            }
        }
        refused("record_signers", .object(["desk": .string(Base64.encode(Array(repeating: 3, count: 31)))]))
        refused("record_signers", .object(["not an id": .string(pinned)]))
        refused("record_signers", .array([]))
        refused("rotation_note", .string(""))
        refused("rotation_note", .string("not base64!"))
        refused("rotation_note", .string(Base64.encode(Array(repeating: 1, count: RotationNote.maxBytes + 1))))
        refused("note_bound", .int(1))
        refused("cloud_lag_since", .int(-1))
        refused("cloud_lag_since", .string("1"))
        o["rotation_note"] = .string(Base64.encode(Array(repeating: 1, count: RotationNote.maxBytes)))
        XCTAssertNoThrow(try LocalStore.decodeSync(.object(o)), "the largest note")
    }

    /// Share groups (sub-plan 07) live in the sealed state only: kept by every commit that is not about them, set or
    /// cleared by one that is, and absent from a store that has none (an older build reads it unchanged).
    func test_share_groups_are_kept_until_a_commit_sets_them() throws {
        let key = Array(repeating: UInt8(9), count: 32)
        let store = try LocalStore(directory: dir, key: key, random: FixedRandom())
        try store.commit(try sampleChange(base: 0))
        XCTAssertNil(try store.load().shares)
        let shares: JSONValue = .object(["group-1": .object(["version": .int(1), "note": .string("opaque to the store")])])
        var set = try sampleChange(base: 1)
        set.shares = .set(shares)
        try store.commit(set)
        XCTAssertEqual(try store.load().shares, shares)
        try store.commit(try sampleChange(base: 2))
        XCTAssertEqual(try store.load().shares, shares, "a commit that is not about shares keeps them")
        XCTAssertEqual(try LocalStore(directory: dir, key: key, random: FixedRandom()).load().shares, shares)
        var clear = try sampleChange(base: 3)
        clear.shares = .set(nil)
        try store.commit(clear)
        XCTAssertNil(try store.load().shares)
    }

    /// The Mac's collections migration marker (sub-plan 07 task 5i): set once, kept by every later commit and by a
    /// reopened store.
    func test_collections_migrated_marker_is_kept_once_set() throws {
        let key = Array(repeating: UInt8(9), count: 32)
        let store = try LocalStore(directory: dir, key: key, random: FixedRandom())
        try store.commit(try sampleChange(base: 0))
        XCTAssertFalse(try store.load().collectionsMigrated)
        var set = try sampleChange(base: 1)
        set.collectionsMigrated = true
        try store.commit(set)
        XCTAssertTrue(try store.load().collectionsMigrated)
        try store.commit(try sampleChange(base: 2))
        XCTAssertTrue(try store.load().collectionsMigrated, "a commit that does not set it keeps it")
        XCTAssertTrue(try LocalStore(directory: dir, key: key, random: FixedRandom()).load().collectionsMigrated)
    }

    func test_sync_state_collection_peers_round_trip_only_when_set() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        XCTAssertNil(p["collection_peers"])   // default is not written: an older state decodes the same
        XCTAssertEqual(try LocalStore.decodeSync(.object(p)).collectionPeers, [])
        var sync = plain
        sync.collectionPeers = ["b-device", "c-device"]
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        XCTAssertEqual(o["collection_peers"], .array([.string("b-device"), .string("c-device")]))
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)), sync)
        o["collection_peers"] = .array([.string("c-device"), .string("b-device")])
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)).collectionPeers, ["b-device", "c-device"])   // kept sorted
        for bad: JSONValue in [.array([.string("b-device"), .string("b-device")]), .array([.string("bad id")]), .string("b-device")] {
            o["collection_peers"] = bad
            XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("collection_peers")) }
        }
    }

    func test_sync_state_icon_peers_round_trip_only_when_set() throws {
        let plain = try XCTUnwrap(try sampleChange(base: 0).sync)
        guard case .object(let p) = LocalStore.encodeSync(plain) else { return XCTFail() }
        XCTAssertNil(p["icon_peers"])   // default is not written: an older state decodes the same
        XCTAssertEqual(try LocalStore.decodeSync(.object(p)).iconPeers, [])
        var sync = plain
        sync.iconPeers = ["b-device", "c-device"]
        guard case .object(var o) = LocalStore.encodeSync(sync) else { return XCTFail() }
        XCTAssertEqual(o["icon_peers"], .array([.string("b-device"), .string("c-device")]))
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)), sync)
        o["icon_peers"] = .array([.string("c-device"), .string("b-device")])
        XCTAssertEqual(try LocalStore.decodeSync(.object(o)).iconPeers, ["b-device", "c-device"])   // kept sorted
        for bad: JSONValue in [.array([.string("b-device"), .string("b-device")]), .array([.string("bad id")]), .string("b-device")] {
            o["icon_peers"] = bad
            XCTAssertThrowsError(try LocalStore.decodeSync(.object(o))) { XCTAssertEqual($0 as? LocalStoreError, .corrupt("icon_peers")) }
        }
    }
}

struct FixedClock: UnixClock { var now: Int64 { 1_700_000_000 } }
