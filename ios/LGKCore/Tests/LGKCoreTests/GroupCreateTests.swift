import XCTest
import Foundation
import Crypto
@testable import LGKCore

/// A `FolderAccess` over a real temporary directory (atomic writes through a temp file and a replace).
final class TempDirFolder: FolderAccess, @unchecked Sendable {
    let root: URL
    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-folder-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }
    deinit { try? FileManager.default.removeItem(at: root) }
    func url(_ path: String) -> URL { path.isEmpty ? root : root.appendingPathComponent(path) }
    func list(_ dir: String) throws -> [String] {
        do { return try FileManager.default.contentsOfDirectory(atPath: url(dir).path) } catch {
            throw FolderAccessError.notFound(dir)
        }
    }
    func read(_ path: String, limit: Int) throws -> [UInt8] {
        guard let h = FileHandle(forReadingAtPath: url(path).path) else { throw FolderAccessError.notFound(path) }
        defer { try? h.close() }
        return Array((try? h.read(upToCount: limit)) ?? Data())
    }
    func writeAtomic(_ path: String, _ data: [UInt8]) throws {
        let target = url(path)
        try FileManager.default.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = target.deletingLastPathComponent().appendingPathComponent(".\(target.lastPathComponent).\(UUID().uuidString).tmp")
        try Data(data).write(to: tmp)
        if FileManager.default.fileExists(atPath: target.path) {
            _ = try FileManager.default.replaceItemAt(target, withItemAt: tmp)
        } else {
            try FileManager.default.moveItem(at: tmp, to: target)
        }
    }
    func remove(_ path: String) throws {
        guard FileManager.default.fileExists(atPath: url(path).path) else { throw FolderAccessError.notFound(path) }
        try FileManager.default.removeItem(at: url(path))
    }
    func exists(_ path: String) -> Bool { FileManager.default.fileExists(atPath: url(path).path) }
}

final class GroupCreateTests: XCTestCase {
    static let now: Int64 = 1_790_001_000
    static let password = "correct horse battery staple 42"
    static let newPassword = "violet tram sundial 1987 pebble"

    /// Fast stand-in for Argon2id in the flow tests (the vector test uses the real Argon2id outputs).
    static let cheapKDF: Keyring.KeyDerivation = { pw, salt in Array(SHA256.hash(data: Array("cheap|".utf8) + Array(pw.utf8) + salt)) }
    static func cheapKey(_ password: String) -> (JSONValue) throws -> [UInt8] {
        { ring in try cheapKDF(password, try Keyring.b64(Keyring.obj(Keyring.obj(ring)["kdf"])["salt"], 16, "salt")) }
    }

    static func vector() throws -> [String: JSONValue] { KeyringTests.obj(try CanonicalJSON.parse(Array(Vectors.data("mac/keyring_write.json")))) }
    static func o(_ v: JSONValue?) -> [String: JSONValue] { KeyringTests.obj(v) }
    static func s(_ v: JSONValue?) -> String { KeyringTests.str(v) }
    static func reads(_ c: [String: JSONValue]) -> QueueRandom {
        guard case .array(let a)? = c["random_reads_hex"] else { return QueueRandom([]) }
        return QueueRandom(a.map { Vectors.hex(s($0)) })
    }
    /// The production Argon2id outputs the generator recorded, by `password|salt`.
    static func tableKDF(_ v: [String: JSONValue]) -> Keyring.KeyDerivation {
        let table = o(v["argon2"]).mapValues { Vectors.hex(s($0)) }
        return { pw, salt in
            guard let key = table["\(pw)|\(Base64.encode(salt))"] else { throw KeyringError("bad-kdf", "no vector key") }
            return key
        }
    }
    /// `ring` with `id`'s `signing_proof` and the `mac` covering it nulled (CryptoKit hedges Ed25519).
    static func withoutProof(_ ring: JSONValue, _ id: String) -> JSONValue {
        var r = o(KeyringTests.editMember(ring, KeyringTests.memberIndex(ring, id)) { $0["signing_proof"] = .null })
        r["mac"] = .null
        return .object(r)
    }

    func reason(_ f: () throws -> Any) -> String? {
        do { _ = try f(); return nil } catch let e as KeyringError { return e.reason } catch let e as FolderSyncError {
            return e.reason
        } catch { return "other: \(error)" }
    }

    // MARK: keyrings against the desktop

    func testKeyringReadableByPython() throws {
        let vec = try Self.vector()
        let kdf = Self.tableKDF(vec)
        let a = try KeyringTests.identity("A")
        let clock = FixedClock(now: Self.now)

        // create_group
        let create = Self.o(vec["create"])
        let rand = Self.reads(create)
        let (ring, gk) = try Keyring.create(password: Self.password, identity: a, name: Self.s(vec["name"]),
                                            groupID: Self.s(vec["group_id"]), random: rand, now: clock, derive: kdf)
        XCTAssertTrue(rand.isEmpty)
        XCTAssertEqual(gk.key, Vectors.hex(Self.s(create["group_key_hex"])))
        XCTAssertEqual(Self.withoutProof(ring, a.deviceID), Self.withoutProof(create["keyring"]!, a.deviceID))
        let bytes = try CanonicalJSON.encode(ring, dialect: .utf8)
        XCTAssertNoThrow(try Keyring.parse(bytes))   // verifies the Swift-made proof
        XCTAssertTrue(Keyring.macOK(ring, key: gk))
        XCTAssertEqual(try Keyring.unwrap(ring, passwordKey: try kdf(Self.password, try Keyring.b64(Self.o(Self.o(ring)["kdf"])["salt"], 16, "s"))), gk)
        XCTAssertEqual(Keyring.memberNames(ring, key: gk)[a.deviceID], .some(Self.s(vec["name"])))

        // rotate: removing a member and changing the password, from the desktop-joined keyring (byte-identical)
        let joined = Self.o(vec["join"])["keyring"]!
        for name in ["remove_member", "change_password"] {
            let c = Self.o(vec[name])
            let remove: [String] = { if case .array(let r)? = c["remove"] { return r.map { Self.s($0) } }; return [] }()
            let r = Self.reads(c)
            let (rotated, newKey) = try Keyring.rotate(joined, trusted: gk, identity: a, newPassword: Self.newPassword,
                                                       remove: remove, random: r, derive: kdf)
            XCTAssertTrue(r.isEmpty, name)
            XCTAssertEqual(try CanonicalJSON.encode(rotated, dialect: .utf8), try CanonicalJSON.encode(c["keyring"]!, dialect: .utf8), name)
            XCTAssertEqual(newKey.key, Vectors.hex(Self.s(c["group_key_hex"])))
            XCTAssertEqual(try Keyring.accept(rotated, trusted: gk, identity: a), newKey)
        }

        // create_for_existing_group
        let ex = Self.o(vec["existing"])
        let exKey = try GroupKey(groupID: Self.s(ex["group_id"]), epoch: 3, key: Vectors.hex(Self.s(ex["group_key_hex"])))
        let er = Self.reads(ex)
        let first = try Keyring.createForExistingGroup(exKey, password: Self.password, identity: a, name: Self.s(vec["name"]),
                                                       random: er, now: clock, derive: kdf)
        XCTAssertTrue(er.isEmpty)
        XCTAssertEqual(Self.withoutProof(first, a.deviceID), Self.withoutProof(ex["keyring"]!, a.deviceID))
        XCTAssertEqual(Self.o(first)["prev_mac"], .null)
        XCTAssertEqual(try Keyring.accept(first, trusted: exKey, identity: a), exKey)

        // Swift-written files for tests/test_sync_from_mac.py (re-written with LGK_WRITE_FROM_MAC=1).
        let dir = Vectors.url("mac/from_mac")
        if ProcessInfo.processInfo.environment["LGK_WRITE_FROM_MAC"] == "1" {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try Data(bytes).write(to: dir.appendingPathComponent("keyring_created.lgkkeys"))
            try Data(try CanonicalJSON.encode(first, dialect: .utf8)).write(to: dir.appendingPathComponent("keyring_existing.lgkkeys"))
            // A folder group made end to end with the production Argon2id.
            let folder = try TempDirFolder()
            let store = MemoryStore()
            let fs = try FolderSync(access: folder, installID: "mac-install-0001")
            let report = try fs.create(store: store, password: Self.password, deviceName: Self.s(vec["name"]),
                                       random: DetRand("from-mac"), clock: clock)
            XCTAssertEqual(report.issues, [])
            let out = dir.appendingPathComponent("folder")
            try? FileManager.default.removeItem(at: out)
            try FileManager.default.copyItem(at: folder.root, to: out)
        }
        // The committed Swift-written files still verify here.
        for file in ["keyring_created.lgkkeys", "keyring_existing.lgkkeys", "folder/LocalGateKeys Sync/keyring.lgkkeys"] {
            XCTAssertNoThrow(try Keyring.parse(Array(try Data(contentsOf: dir.appendingPathComponent(file)))), file)
        }
        // ...and are what create / createForExistingGroup write today (up to the hedged proof), so they cannot go stale.
        for (file, made) in [("keyring_created.lgkkeys", ring), ("keyring_existing.lgkkeys", first)] {
            let committed = try Keyring.parse(Array(try Data(contentsOf: dir.appendingPathComponent(file))))
            XCTAssertEqual(Self.withoutProof(committed, a.deviceID), Self.withoutProof(made, a.deviceID), "\(file) is stale")
        }
    }

    // MARK: folder groups

    func testCreateFolderGroupThenJoinFromSecondDevice() throws {
        let folder = try TempDirFolder()
        let mac = MemoryStore(), phone = MemoryStore()
        let fsMac = try FolderSync(access: folder, installID: "mac-install")
        let report = try fsMac.create(store: mac, password: Self.password, deviceName: "Mac", random: DetRand("mac"),
                                      clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        XCTAssertEqual(report.issues, [])
        let state = try XCTUnwrap(mac.snapshot.sync)
        XCTAssertTrue(state.hasFolder)
        XCTAssertEqual(state.epoch, 1)
        XCTAssertEqual(state.members, [state.deviceID])
        XCTAssertEqual(state.keyring, try folder.read(FolderLayout.keyringPath, limit: 1 << 20))
        XCTAssertTrue(folder.exists(FolderLayout.deviceFile(state.deviceID)!))
        XCTAssertTrue(folder.exists(FolderLayout.signatureFile(state.deviceID)!))
        let ring = try Keyring.parse(state.keyring!)
        XCTAssertEqual(Keyring.obj(ring)["prev_mac"], .null)
        XCTAssertEqual(Keyring.memberNames(ring, key: try state.groupKey())[state.deviceID], .some("Mac"))

        // Refusals: a vault already in a group, a folder that already holds one.
        XCTAssertEqual(reason { try fsMac.create(store: mac, password: Self.password, deviceName: "Mac", random: DetRand("x"),
                                                 clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, "already-joined")
        XCTAssertEqual(reason { try fsMac.create(store: MemoryStore(), password: Self.password, deviceName: "Mac",
                                                 random: DetRand("x"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF) },
                       "folder-in-use")
        XCTAssertEqual(reason { try fsMac.create(store: MemoryStore(), password: "short", deviceName: "Mac",
                                                 random: DetRand("x"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF) },
                       "folder-in-use")

        // A second device joins with the sync password, and both see each other.
        let fsPhone = try FolderSync(access: folder, installID: "phone-install")
        let joined = try fsPhone.join(store: phone, deviceName: "iPhone", random: DetRand("phone"),
                                      clock: FixedClock(now: Self.now + 10), passwordKey: Self.cheapKey(Self.password))
        XCTAssertEqual(joined.issues, [])
        let p = try XCTUnwrap(phone.snapshot.sync)
        XCTAssertEqual(p.groupID, state.groupID)
        XCTAssertEqual(p.key, state.key)
        XCTAssertEqual(Set(p.members), [state.deviceID, p.deviceID])
        let again = fsMac.runOnce(store: mac, random: DetRand("mac2"), clock: FixedClock(now: Self.now + 20))
        XCTAssertEqual(again.issues, [])
        XCTAssertEqual(Set(mac.snapshot.sync!.members), [state.deviceID, p.deviceID])

        // The Mac removes the phone: epoch 2, new password, the phone's files are gone and it is refused.
        let rotated = try fsMac.rotate(store: mac, newPassword: Self.newPassword, remove: [p.deviceID], keep: nil,
                                       random: DetRand("rot"), clock: FixedClock(now: Self.now + 30), derive: Self.cheapKDF)
        XCTAssertEqual(rotated.issues, [])
        let m2 = try XCTUnwrap(mac.snapshot.sync)
        XCTAssertEqual(m2.epoch, 2)
        XCTAssertEqual(m2.members, [m2.deviceID])
        XCTAssertFalse(folder.exists(FolderLayout.deviceFile(p.deviceID)!))
        XCTAssertFalse(folder.exists(FolderLayout.signatureFile(p.deviceID)!))
        let phoneRun = fsPhone.runOnce(store: phone, random: DetRand("p3"), clock: FixedClock(now: Self.now + 40))
        // Not listed at the new epoch; the Mac's signed removal notice verifies (signer: the Mac).
        XCTAssertEqual(phoneRun.issues.map(\.kind), ["rejoin-required", "removal-notice"])
        XCTAssertEqual(phoneRun.issues.last?.detail, m2.deviceID)
    }

    func testAddFolderToWiFiGroup() throws {
        let wifi = try SyncGroup.createWiFi(installID: "mac-install", random: DetRand("wifi"))
        XCTAssertFalse(wifi.hasFolder)
        XCTAssertEqual(wifi.epoch, 1)
        XCTAssertEqual(wifi.key.count, 32)
        XCTAssertNotNil(wifi.groupID.range(of: "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                                           options: .regularExpression))
        XCTAssertNotEqual(wifi.groupID, wifi.deviceID)
        XCTAssertNotEqual(try SyncGroup.createWiFi(installID: "mac-install", random: SystemRandomSource()).groupID, wifi.groupID)

        // A paired Wi-Fi peer holding the same group key (from enrollment), with its own identity.
        var peerState = wifi
        peerState.identity = try DeviceIdentity.generate(random: DetRand("peer"))
        peerState.installID = "peer-install"
        let mac = MemoryStore(StoreSnapshot(sync: wifi)), peer = MemoryStore(StoreSnapshot(sync: peerState))
        let folder = try TempDirFolder()
        let fsMac = try FolderSync(access: folder, installID: "mac-install")
        XCTAssertEqual(fsMac.runOnce(store: mac, random: DetRand("r"), clock: FixedClock(now: Self.now)).issues.map(\.kind),
                       ["folder-missing"])
        let report = try fsMac.addFolder(toGroup: mac, password: Self.password, deviceName: "Mac", freshKey: false,
                                         random: DetRand("add"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        XCTAssertEqual(report.issues, [])
        let m = try XCTUnwrap(mac.snapshot.sync)
        XCTAssertTrue(m.hasFolder)
        XCTAssertEqual(m.epoch, 1); XCTAssertEqual(m.key, wifi.key); XCTAssertEqual(m.identity, wifi.identity)
        let ring = try Keyring.parse(try folder.read(FolderLayout.keyringPath, limit: 1 << 20))
        XCTAssertEqual(Keyring.obj(ring)["prev_mac"], .null)
        XCTAssertEqual(try Keyring.accept(ring, trusted: try wifi.groupKey(), identity: wifi.identity), try wifi.groupKey())
        XCTAssertEqual(reason { try fsMac.addFolder(toGroup: mac, password: Self.password, deviceName: "Mac", freshKey: false,
                                                    random: DetRand("x"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF) },
                       "already-has-folder")

        // The peer adds the same folder: it attaches with the password and keeps its identity.
        let fsPeer = try FolderSync(access: folder, installID: "peer-install")
        let attached = try fsPeer.addFolder(toGroup: peer, password: Self.password, deviceName: "Laptop", freshKey: false,
                                            random: DetRand("peer-add"), clock: FixedClock(now: Self.now + 5), derive: Self.cheapKDF)
        XCTAssertEqual(attached.issues, [])
        XCTAssertEqual(peer.snapshot.sync!.identity, peerState.identity)
        XCTAssertEqual(Set(peer.snapshot.sync!.members), [wifi.deviceID, peerState.deviceID])

        // Audit M9: with a removed Wi-Fi peer the stored key may not protect a folder, unless a fresh key is chosen.
        var removed = try SyncGroup.createWiFi(installID: "mac-install", random: DetRand("wifi2"))
        removed.lanPeers = [LanPeer(deviceID: "gone-1", groupID: removed.groupID, signingPublic: Array(repeating: 1, count: 32),
                                    exchangePublic: Array(repeating: 2, count: 32), revoked: true)]
        let store = MemoryStore(StoreSnapshot(sync: removed))
        let other = try FolderSync(access: try TempDirFolder(), installID: "mac-install")
        XCTAssertEqual(reason { try other.addFolder(toGroup: store, password: Self.password, deviceName: "Mac", freshKey: false,
                                                    random: DetRand("x"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF) },
                       "lan-peer-removed")
        XCTAssertEqual(store.commits, 0)
        _ = try other.addFolder(toGroup: store, password: Self.password, deviceName: "Mac", freshKey: true,
                                random: DetRand("fresh"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        XCTAssertEqual(store.snapshot.sync!.epoch, 2)
        XCTAssertNotEqual(store.snapshot.sync!.key, removed.key)
        XCTAssertEqual(store.snapshot.sync!.groupID, removed.groupID)
    }

    /// Remove without a new sync password (spec 2026-11-26): a plain Wi-Fi removal (a `drop` record) needs no fresh
    /// key for a folder added later; a lost device in a Wi-Fi-only group (`keyKnown`, desktop `lan_removed`) does,
    /// and the fresh key clears the mark.
    func testLostWiFiPeerMakesAFolderAddedLaterUseAFreshKey() throws {
        var group = try SyncGroup.createWiFi(installID: "mac-install", random: DetRand("wifi3"))
        let kept = "a1b2c3d4-0000-4000-8000-000000000001", lost = "a1b2c3d4-0000-4000-8000-000000000002"
        for id in [kept, lost] {
            group.lanPeers.append(LanPeer(deviceID: id, groupID: group.groupID, signingPublic: Array(repeating: 1, count: 32),
                                          exchangePublic: Array(repeating: 2, count: 32)))
        }
        let plain = try LanRemoval.droppingPeers([kept], in: group, now: Self.now)
        XCTAssertFalse(plain.lanRemoved)
        XCTAssertFalse(FolderSync.needsFreshKey(plain), "a plain removal record is no reason for a new key")
        let marked = try LanRemoval.droppingPeers([lost], in: plain, now: Self.now, keyKnown: true)
        XCTAssertTrue(marked.lanRemoved)
        XCTAssertEqual(marked.lanPeers.first { $0.deviceID == lost }?.revoked, true)
        XCTAssertTrue(RemovalRecords.removedDeviceIDs(marked).contains(lost))
        XCTAssertTrue(FolderSync.needsFreshKey(marked))
        XCTAssertEqual(try LanRemoval.droppingPeers([lost], in: marked, now: Self.now, keyKnown: true), marked,
                       "already revoked: nothing changes")
        var withFolder = plain
        withFolder.hasFolder = true
        XCTAssertFalse(try LanRemoval.droppingPeers([lost], in: withFolder, now: Self.now, keyKnown: true).lanRemoved,
                       "a group with a folder changes the key instead")

        let store = MemoryStore(StoreSnapshot(sync: marked))
        let fs = try FolderSync(access: try TempDirFolder(), installID: "mac-install")
        XCTAssertEqual(reason { try fs.addFolder(toGroup: store, password: Self.password, deviceName: "Mac", freshKey: false,
                                                 random: DetRand("x"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF) },
                       "lan-peer-removed")
        XCTAssertEqual(store.commits, 0)
        _ = try fs.addFolder(toGroup: store, password: Self.password, deviceName: "Mac", freshKey: true,
                             random: DetRand("fresh"), clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        let after = try XCTUnwrap(store.snapshot.sync)
        XCTAssertEqual(after.epoch, marked.epoch + 1)
        XCTAssertNotEqual(after.key, marked.key)
        XCTAssertFalse(after.lanRemoved, "the new key is not known to the removed device")
        // Its rotation note lists the removed peers, never a member of the new key file (only this device), so it has
        // authority (re-review R6-M1).
        let held = try XCTUnwrap(RemovalRecords.heldNote(after))
        XCTAssertTrue(after.noteBound)
        XCTAssertEqual(Set(held.removed), [kept, lost])
        XCTAssertEqual(RemovalRecords.ringMembers(after, epoch: after.epoch), [after.deviceID])
        XCTAssertTrue(RemovalRecords.noteAuthority(after, held, members: RemovalRecords.ringMembers(after, epoch: after.epoch)))
    }

    /// A rotation another device made drops the members it removed from this device's Wi-Fi peers (desktop
    /// run_once); a re-join of the same group keeps the Wi-Fi peers (desktop join).
    func testOtherDeviceRotationDropsRemovedLanPeersAndRejoinKeepsThem() throws {
        let folder = try TempDirFolder()
        let mac = MemoryStore(), phone = MemoryStore(), laptop = MemoryStore()
        let fsMac = try FolderSync(access: folder, installID: "mac-install")
        _ = try fsMac.create(store: mac, password: Self.password, deviceName: "Mac", random: DetRand("m"),
                             clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        let fsPhone = try FolderSync(access: folder, installID: "phone-install")
        _ = try fsPhone.join(store: phone, deviceName: "iPhone", random: DetRand("p"), clock: FixedClock(now: Self.now + 1),
                             passwordKey: Self.cheapKey(Self.password))
        let fsLaptop = try FolderSync(access: folder, installID: "laptop-install")
        _ = try fsLaptop.join(store: laptop, deviceName: "Laptop", random: DetRand("l"), clock: FixedClock(now: Self.now + 2),
                              passwordKey: Self.cheapKey(Self.password))
        let m = mac.snapshot.sync!.deviceID, p = phone.snapshot.sync!.deviceID, l = laptop.snapshot.sync!.deviceID
        XCTAssertEqual(Set(laptop.snapshot.sync!.members), [m, p, l])
        func peer(_ id: String) -> LanPeer {
            LanPeer(deviceID: id, groupID: mac.snapshot.sync!.groupID, signingPublic: Array(repeating: 1, count: 32),
                    exchangePublic: Array(repeating: 2, count: 32))
        }
        laptop.snapshot.sync!.lanPeers = [peer(m), peer(p)]

        // The Mac removes the phone; the laptop picks up the new keyring from the folder.
        _ = fsMac.runOnce(store: mac, random: DetRand("m1"), clock: FixedClock(now: Self.now + 3))
        _ = try fsMac.rotate(store: mac, newPassword: Self.newPassword, remove: [p], keep: [l], random: DetRand("rot"),
                             clock: FixedClock(now: Self.now + 4), derive: Self.cheapKDF)
        _ = fsLaptop.runOnce(store: laptop, random: DetRand("l1"), clock: FixedClock(now: Self.now + 5))
        XCTAssertEqual(laptop.snapshot.sync!.epoch, 2)
        XCTAssertEqual(laptop.snapshot.sync!.lanPeers.map(\.deviceID), [m])

        // A re-join from another installation of the same vault keeps the Wi-Fi peer list.
        let fsLaptop2 = try FolderSync(access: folder, installID: "laptop-install-2")
        _ = try fsLaptop2.join(store: laptop, deviceName: "Laptop", random: DetRand("l2"), clock: FixedClock(now: Self.now + 6),
                               passwordKey: Self.cheapKey(Self.newPassword))
        XCTAssertEqual(laptop.snapshot.sync!.installID, "laptop-install-2")
        XCTAssertEqual(laptop.snapshot.sync!.lanPeers.map(\.deviceID), [m])
    }

    // MARK: limits and refusals

    func testMemberLimit16() throws {
        let a = try KeyringTests.identity("A")
        var (ring, gk) = try Keyring.create(password: Self.password, identity: a, name: "Mac", groupID: nil,
                                            random: DetRand("limit"), now: FixedClock(now: Self.now), derive: Self.cheapKDF)
        for i in 1..<Keyring.maxMembers {
            let id = try DeviceIdentity.generate(random: DetRand("member-\(i)"))
            (ring, _) = try Keyring.join(ring, identity: id, name: "Device \(i)", random: DetRand("j\(i)"),
                                         now: FixedClock(now: Self.now + Int64(i)), passwordKey: { try Self.cheapKey(Self.password)(ring) })
        }
        XCTAssertEqual(Keyring.arr(Keyring.obj(ring)["members"]).count, 16)
        XCTAssertNoThrow(try Keyring.parse(try CanonicalJSON.encode(ring, dialect: .utf8)))
        let extra = try DeviceIdentity.generate(random: DetRand("member-17"))
        XCTAssertEqual(reason { try Keyring.join(ring, identity: extra, name: "One too many", random: DetRand("j17"),
                                                 now: FixedClock(now: Self.now), passwordKey: { try Self.cheapKey(Self.password)(ring) }) },
                       "too-many-members")
        // A rotation keeps all 16 (and re-encrypts their names).
        let (rotated, newKey) = try Keyring.rotate(ring, trusted: gk, identity: a, newPassword: Self.newPassword, remove: [],
                                                   random: DetRand("rot16"), derive: Self.cheapKDF)
        XCTAssertEqual(Keyring.arr(Keyring.obj(rotated)["members"]).count, 16)
        XCTAssertFalse(Keyring.memberNames(rotated, key: newKey).values.contains(nil))
        gk = newKey
        XCTAssertEqual(try Keyring.accept(rotated, trusted: gk, identity: a), gk)
    }

    func testWrongPasswordRefused() throws {
        let folder = try TempDirFolder()
        let mac = MemoryStore()
        let fs = try FolderSync(access: folder, installID: "mac-install")
        XCTAssertEqual(reason { try fs.create(store: mac, password: "tooshort", deviceName: "Mac", random: DetRand("w"),
                                              clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, "weak-password")
        XCTAssertEqual(reason { try fs.create(store: mac, password: "aaaaaaaaaaaaaaaa", deviceName: "Mac", random: DetRand("w"),
                                              clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, "weak-password")
        XCTAssertEqual(reason { try fs.create(store: mac, password: Self.password, deviceName: "", random: DetRand("w"),
                                              clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, "bad-name")
        XCTAssertFalse(folder.exists(FolderLayout.keyringPath))
        XCTAssertEqual(mac.commits, 0)
        _ = try fs.create(store: mac, password: Self.password, deviceName: "Mac", random: DetRand("ok"),
                          clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
        let before = try folder.read(FolderLayout.keyringPath, limit: 1 << 20)

        // A wrong password on the joining device: nothing written, nothing stored.
        let phone = MemoryStore()
        let fsPhone = try FolderSync(access: folder, installID: "phone-install")
        XCTAssertEqual(reason { try fsPhone.join(store: phone, deviceName: "iPhone", random: DetRand("p"),
                                                 clock: FixedClock(now: Self.now), passwordKey: Self.cheapKey("not the sync password 99")) },
                       "password")
        XCTAssertEqual(try folder.read(FolderLayout.keyringPath, limit: 1 << 20), before)
        XCTAssertEqual(phone.commits, 0)

        // Rotating: a weak password, removing itself or an invalid id are refused before the rotation's first sync
        // run (owner decision 2026-11-19, D), so nothing is written or stored, not even this device's own file.
        let commits = mac.commits
        let ownFile = try folder.read(FolderLayout.deviceFile(mac.snapshot.sync!.deviceID)!, limit: 1 << 24)
        for (pw, remove, want) in [("weak", [String](), "weak-password"),
                                   (Self.newPassword, [mac.snapshot.sync!.deviceID], "cannot-remove-self"),
                                   (Self.newPassword, ["not a device id"], "not-member")] {
            XCTAssertEqual(reason { try fs.rotate(store: mac, newPassword: pw, remove: remove, keep: nil, random: DetRand("r"),
                                                  clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, want)
        }
        XCTAssertEqual(try folder.read(FolderLayout.keyringPath, limit: 1 << 20), before)
        XCTAssertEqual(mac.commits, commits)
        XCTAssertEqual(try folder.read(FolderLayout.deviceFile(mac.snapshot.sync!.deviceID)!, limit: 1 << 24), ownFile)
        // The current password again, or a stranger, are refused by the keyring after that run: nothing rotated.
        for (pw, remove, want) in [(Self.password, [String](), "password-reused"),
                                   (Self.newPassword, ["not-a-member"], "not-member")] {
            XCTAssertEqual(reason { try fs.rotate(store: mac, newPassword: pw, remove: remove, keep: nil, random: DetRand("r"),
                                                  clock: FixedClock(now: Self.now), derive: Self.cheapKDF) }, want)
        }
        XCTAssertEqual(try folder.read(FolderLayout.keyringPath, limit: 1 << 20), before)
        XCTAssertEqual(mac.snapshot.sync?.epoch, 1)

        // Changing the password: the old one no longer opens the keyring, the new one does.
        _ = try fs.rotate(store: mac, newPassword: Self.newPassword, remove: [], keep: nil, random: DetRand("cp"),
                          clock: FixedClock(now: Self.now + 1), derive: Self.cheapKDF)
        let ring = try Keyring.parse(try folder.read(FolderLayout.keyringPath, limit: 1 << 20))
        XCTAssertEqual(reason { try Keyring.unwrap(ring, passwordKey: try Self.cheapKey(Self.password)(ring)) }, "password")
        XCTAssertEqual(try Keyring.unwrap(ring, passwordKey: try Self.cheapKey(Self.newPassword)(ring)).epoch, 2)
    }

    /// Audit M10: a device about to be removed adds a member it controls at the same epoch; a rotation with
    /// no explicit `keep` must not wrap the new key to it until the user confirms it.
    func testRotationSkipsUnconfirmedMembers() throws {
        func scenario(confirmC: Bool) throws -> (JSONValue, mac: String, b: String, c: String) {
            let folder = try TempDirFolder()
            let mac = MemoryStore(), laptop = MemoryStore()
            let fsMac = try FolderSync(access: folder, installID: "mac-install")
            _ = try fsMac.create(store: mac, password: Self.password, deviceName: "Mac", random: DetRand("m"),
                                 clock: FixedClock(now: Self.now), derive: Self.cheapKDF)
            let fsB = try FolderSync(access: folder, installID: "b-install")
            _ = try fsB.join(store: laptop, deviceName: "Laptop", random: DetRand("b"), clock: FixedClock(now: Self.now + 1),
                             passwordKey: Self.cheapKey(Self.password))
            let b = laptop.snapshot.sync!.deviceID
            _ = fsMac.runOnce(store: mac, random: DetRand("m1"), clock: FixedClock(now: Self.now + 2))
            XCTAssertEqual(mac.snapshot.sync!.unackedMembers, [b])
            XCTAssertEqual(try fsMac.acknowledgeMembers(store: mac, [b]), 1)
            // B (holding the group key) adds C, a member it controls, at the same epoch.
            let raw = try folder.read(FolderLayout.keyringPath, limit: 1 << 20)
            let ring = try Keyring.parse(raw)
            let c = try DeviceIdentity.generate(random: DetRand("c"))
            let (withC, _) = try Keyring.join(ring, identity: c, name: "Sock puppet", random: DetRand("cj"),
                                              now: FixedClock(now: Self.now + 3), passwordKey: { try Self.cheapKey(Self.password)(ring) })
            try folder.writeAtomic(FolderLayout.keyringPath, try CanonicalJSON.encode(withC, dialect: .utf8))
            _ = fsMac.runOnce(store: mac, random: DetRand("m2"), clock: FixedClock(now: Self.now + 4))
            XCTAssertEqual(mac.snapshot.sync!.unackedMembers, [c.deviceID])
            XCTAssertTrue(mac.snapshot.sync!.members.contains(c.deviceID))
            if confirmC { XCTAssertEqual(try fsMac.acknowledgeMembers(store: mac, [c.deviceID, "someone-else"]), 1) }
            _ = try fsMac.rotate(store: mac, newPassword: Self.newPassword, remove: [b], keep: nil, random: DetRand("rot"),
                                 clock: FixedClock(now: Self.now + 5), derive: Self.cheapKDF)
            XCTAssertEqual(mac.snapshot.sync!.unackedMembers, [])
            // B, chosen for removal, gets a signed notice; C, dropped only for being unconfirmed, gets none.
            XCTAssertTrue(folder.exists(RemovalNotice.path(b)!))
            XCTAssertFalse(folder.exists(RemovalNotice.path(c.deviceID)!))
            return (try Keyring.parse(try folder.read(FolderLayout.keyringPath, limit: 1 << 20)), mac.snapshot.sync!.deviceID, b, c.deviceID)
        }
        let (unconfirmed, mac, _, c) = try scenario(confirmC: false)
        XCTAssertEqual(FolderSync.memberIDs(unconfirmed), [mac])
        XCTAssertNil(Keyring.obj(Keyring.obj(unconfirmed)["device_wraps"])[c])
        let (confirmed, mac2, b2, c2) = try scenario(confirmC: true)
        XCTAssertEqual(FolderSync.memberIDs(confirmed), [mac2, c2])
        XCTAssertFalse(FolderSync.memberIDs(confirmed).contains(b2))
    }

    // MARK: a rotation syncs once first (owner decision 2026-11-19, D; desktop test_scanfix_py-sync_rotation_merge.py)

    /// A (Mac) made the group, B (laptop) and C (iPhone) joined, and A confirmed C, and B when `confirmB`.
    final class Trio {
        let folder: TempDirFolder
        let a = MemoryStore(), b = MemoryStore(), c = MemoryStore()
        let fsA: FolderSync, fsB: FolderSync, fsC: FolderSync

        init(confirmB: Bool = true) throws {
            folder = try TempDirFolder()
            fsA = try FolderSync(access: folder, installID: "a-install")
            fsB = try FolderSync(access: folder, installID: "b-install")
            fsC = try FolderSync(access: folder, installID: "c-install")
            let now = GroupCreateTests.now
            _ = try fsA.create(store: a, password: GroupCreateTests.password, deviceName: "Mac", random: DetRand("a"),
                               clock: FixedClock(now: now), derive: GroupCreateTests.cheapKDF)
            _ = try fsB.join(store: b, deviceName: "Laptop", random: DetRand("b"), clock: FixedClock(now: now + 1),
                             passwordKey: GroupCreateTests.cheapKey(GroupCreateTests.password))
            _ = try fsC.join(store: c, deviceName: "iPhone", random: DetRand("c"), clock: FixedClock(now: now + 2),
                             passwordKey: GroupCreateTests.cheapKey(GroupCreateTests.password))
            _ = fsA.runOnce(store: a, random: DetRand("a1"), clock: FixedClock(now: now + 3))
            XCTAssertEqual(try fsA.acknowledgeMembers(store: a, confirmB ? [bID, cID] : [cID]), confirmB ? 2 : 1)
        }

        var aID: String { a.snapshot.sync!.deviceID }
        var bID: String { b.snapshot.sync!.deviceID }
        var cID: String { c.snapshot.sync!.deviceID }
    }

    static let madeOnB = "12121212-3434-4565-8787-909090909090"

    /// B adds a note and syncs it to the folder; A has not run since.
    static func addOnB(_ t: Trio) throws {
        let s = t.b.snapshot
        var records = s.records
        records[madeOnB] = CollectionCatalogTests.item(madeOnB, title: "Made on B")
        try t.b.commit(StoreChange(baseRevision: s.revision, records: records, meta: s.meta, sync: s.sync))
        _ = t.fsB.runOnce(store: t.b, random: DetRand("b2"), clock: FixedClock(now: now + 10))
        XCTAssertNil(t.a.snapshot.records[madeOnB])
    }

    func testRemovedDevicesLastEditsAreMergedBeforeTheirFilesGo() throws {
        let t = try Trio()
        try Self.addOnB(t)
        let bID = t.bID
        _ = try t.fsA.rotate(store: t.a, newPassword: Self.newPassword, remove: [bID], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: Self.cheapKDF)
        XCTAssertEqual(t.a.snapshot.sync?.epoch, 2)
        XCTAssertNotNil(t.a.snapshot.records[Self.madeOnB], "B's last edit was merged before its files went")
        XCTAssertFalse(t.folder.exists(FolderLayout.deviceFile(bID)!))
        let run = t.fsC.runOnce(store: t.c, random: DetRand("c2"), clock: FixedClock(now: Self.now + 30))
        XCTAssertFalse(run.issues.contains { $0.kind == "rejoin-required" }, "\(run.issues)")
        XCTAssertEqual(t.c.snapshot.sync?.epoch, 2)
        XCTAssertNotNil(t.c.snapshot.records[Self.madeOnB], "C gets it from A")
    }

    func testAnUnconfirmedDeviceDroppedByKeepIsMergedFirst() throws {
        let t = try Trio(confirmB: false)
        try Self.addOnB(t)
        let bID = t.bID, cID = t.cID
        XCTAssertEqual(t.a.snapshot.sync!.unackedMembers, [bID])
        // A password change: B, never confirmed, is dropped (audit M10) and, not chosen for removal, gets no notice.
        _ = try t.fsA.rotate(store: t.a, newPassword: Self.newPassword, remove: [], keep: nil, random: DetRand("ra"),
                             clock: FixedClock(now: Self.now + 20), derive: Self.cheapKDF)
        XCTAssertEqual(t.a.snapshot.sync?.epoch, 2)
        XCTAssertEqual(Set(t.a.snapshot.sync!.members), [t.aID, cID])
        XCTAssertNotNil(t.a.snapshot.records[Self.madeOnB], "B's last edit was merged before its files went")
        XCTAssertFalse(t.folder.exists(FolderLayout.deviceFile(bID)!))
        XCTAssertFalse(t.folder.exists(RemovalNotice.path(bID)!))
    }

    func testRotatingFromAStaleEpochIsRefusedAfterTheFirstRun() throws {
        let t = try Trio()
        let aID = t.aID, cID = t.cID
        // B changes the sync password (keeping A and C); A has not run since.
        _ = try t.fsB.rotate(store: t.b, newPassword: Self.newPassword, remove: [], keep: [aID, cID], random: DetRand("rb"),
                             clock: FixedClock(now: Self.now + 10), derive: Self.cheapKDF)
        XCTAssertEqual(t.b.snapshot.sync?.epoch, 2)
        let ringB = try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20)
        // A removes C from the device list it saw at epoch 1: its first run takes B's rotation, so that list is stale.
        XCTAssertEqual(reason { try t.fsA.rotate(store: t.a, newPassword: Self.newPassword, remove: [cID], keep: nil,
                                                 random: DetRand("ra"), clock: FixedClock(now: Self.now + 20),
                                                 derive: Self.cheapKDF) }, "stale-trust")
        XCTAssertEqual(t.a.snapshot.sync?.epoch, 2, "the run took B's rotation")
        XCTAssertEqual(try t.folder.read(FolderLayout.keyringPath, limit: 1 << 20), ringB, "not rotated again")
        XCTAssertFalse(t.folder.exists(RemovalNotice.path(cID)!), "no notice for C")
        XCTAssertTrue(t.folder.exists(FolderLayout.deviceFile(cID)!), "C's file stays")
    }
}
