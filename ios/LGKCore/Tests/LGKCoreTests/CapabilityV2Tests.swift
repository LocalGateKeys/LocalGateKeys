import XCTest
import Foundation
@testable import LGKCore

// Second-kind capability files and the per-group pin (desktop `tests/test_capability_v2.py`, Kotlin
// `CapabilityV2Test`), against `tests/vectors/sync/attachments/capability_v2.json` from `scripts/make_sync_vectors.py`.

private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func a(_ v: JSONValue?) -> [JSONValue] { if case .array(let x)? = v { return x }; return [] }
private func s(_ v: JSONValue?) -> String { if case .string(let x)? = v { return x }; return "" }
private func i(_ v: JSONValue?) -> Int64 { if case .int(let x)? = v { return x }; return -1 }
private func b(_ v: JSONValue?) -> Bool { if case .bool(let x)? = v { return x }; return false }
private func optS(_ v: JSONValue?) -> String? { if case .string(let x)? = v { return x }; return nil }
private func optI(_ v: JSONValue?) -> Int64? { if case .int(let x)? = v { return x }; return nil }

/// In-memory pin store; `failWrites` makes every write throw.
final class MemoryPinStore: CapabilityPinStore, @unchecked Sendable {
    var data: [UInt8]?
    var failWrites = false
    func read() -> [UInt8]? { data }
    func write(_ data: [UInt8]) throws {
        if failWrites { throw FolderSyncError("write-failed", "test") }
        self.data = data
    }
}

final class CapabilityV2Tests: XCTestCase {
    static let group = "5b0c7d3e-9a41-4f6b-8c2d-3e1a7f905b64"
    let seeded = ["A", "B", "C"]
    var tmp: URL?

    // Pins are switched off in the shipped code for now (`CapabilityPins.enabled`); the tests that need them turn them
    // on, and every test ends with them off again.
    override func tearDownWithError() throws {
        CapabilityPins.enabled = false
        if let tmp { try? FileManager.default.removeItem(at: tmp) }
    }

    func vector() throws -> [String: JSONValue] {
        o(try CanonicalJSON.parse(Array(try Vectors.data("attachments/capability_v2.json"))))
    }

    func feature(_ name: String) throws -> FeatureCapability.Feature {
        try XCTUnwrap(FeatureCapability.Feature.allCases.first { ($0.pinName ?? "heir") == name }, name)
    }

    func gk1() throws -> GroupKey { try FolderSyncTests.epoch1() }

    func signerOf(_ who: String) throws -> String { Base64.encode(try KeyringTests.identity(who).signingPublicKey) }

    /// Writes vector device `who`'s capability file of either kind for `f` (epoch 1) into `folder`.
    func write(_ folder: MemoryFolder, _ who: String, _ f: FeatureCapability.Feature, v2: Bool) throws {
        let identity = try KeyringTests.identity(who)
        let gk = try gk1()
        let clock = FixedClock(now: EngineTests.T0)
        let file: (file: [UInt8], sig: [UInt8])
        let paths: (cap: String, sig: String)
        if v2 {
            file = try FeatureCapability.encodeV2(key: gk, identity: identity, feature: f, clock: clock, random: DetRand("v2|\(who)|\(f)"))
            paths = try XCTUnwrap(FolderBlobs.capV2Paths(identity.deviceID, feature: f))
        } else {
            file = try FeatureCapability.encode(key: gk, identity: identity, feature: f, clock: clock, random: DetRand("v1|\(who)|\(f)"))
            paths = try XCTUnwrap(FolderBlobs.capPaths(identity.deviceID, feature: f))
        }
        folder.files[paths.cap] = file.file
        folder.files[paths.sig] = file.sig
    }

    func removeV2(_ folder: MemoryFolder, _ who: String, _ f: FeatureCapability.Feature) throws {
        let paths = try XCTUnwrap(FolderBlobs.capV2Paths(try KeyringTests.identity(who).deviceID, feature: f))
        folder.files[paths.cap] = nil
        folder.files[paths.sig] = nil
    }

    // MARK: the shared vector

    func test_constants_match_the_vector() throws {
        let doc = try vector()
        XCTAssertEqual(i(doc["reserved_counter_min"]), FeatureCapability.reservedCounterMin)
        XCTAssertEqual(FeatureCapability.reservedCounterMin, (1 << 53) - 16)
        let features = o(doc["features"])
        XCTAssertEqual(Set(features.keys), Set(FeatureCapability.Feature.allCases.map { $0.pinName ?? "heir" }))
        for (name, spec) in features {
            let f = try feature(name)
            let sp = o(spec)
            XCTAssertEqual(s(sp["v1_suffix"]), f.suffix, name)
            XCTAssertEqual(s(sp["v1_sig_suffix"]), f.signatureSuffix, name)
            XCTAssertEqual(i(sp["v1_counter"]), f.counter, name)
            XCTAssertEqual(optS(sp["v2_suffix"]), f.v2Suffix, name)
            XCTAssertEqual(optS(sp["v2_sig_suffix"]), f.v2SignatureSuffix, name)
            XCTAssertEqual(optI(sp["v2_counter"]), f.v2Counter, name)
            if let c = f.v2Counter { XCTAssertGreaterThanOrEqual(c, FeatureCapability.reservedCounterMin, name) }
        }
        XCTAssertEqual(CapabilityPins.features, ["documents", "collections", "icons"])
    }

    func test_every_vector_case_verifies_as_expected() throws {
        let doc = try vector()
        let gk = try GroupKey(groupID: s(doc["group_id"]), epoch: i(doc["epoch"]), key: Vectors.hex(s(doc["group_key_hex"])))
        let devices = o(doc["devices"])
        let files = o(doc["files"])
        let cases = a(doc["cases"]).map { o($0) }
        XCTAssertEqual(cases.count, 34)
        XCTAssertEqual(cases.filter { b($0["valid"]) }.count, 8)
        for c in cases {
            let name = s(c["name"])
            let file = o(files[s(c["file"])])
            let raw = try Base64.decodeStrict(s(file["file_b64"]))
            let sig = try Base64.decodeStrict(s(file["sig_b64"]))
            let deviceID = s(o(devices[s(c["device"])])["device_id"])
            let signer = s(o(devices[s(c["signer"])])["signer_b64"])
            let f = try feature(s(c["feature"]))
            let kind = s(c["kind"])
            XCTAssertTrue(kind == "v1" || kind == "v2", name)
            let v2 = kind == "v2"
            let got = v2
                ? FeatureCapability.verifyV2(raw, sig: sig, key: gk, deviceID: deviceID, signer: signer, feature: f)
                : FeatureCapability.verify(raw, sig: sig, key: gk, deviceID: deviceID, signer: signer, feature: f)
            XCTAssertEqual(got, b(c["valid"]), name)
            // The same bytes through the folder reader, under the file names the case names.
            let folder = MemoryFolder()
            let blobs = FolderBlobs(access: folder)
            guard let paths = v2 ? FolderBlobs.capV2Paths(deviceID, feature: f) : FolderBlobs.capPaths(deviceID, feature: f) else {
                XCTAssertFalse(b(c["valid"]), name)
                continue
            }
            folder.files[paths.cap] = raw
            folder.files[paths.sig] = sig
            let read = v2
                ? blobs.capableV2(gk, deviceID: deviceID, signer: signer, feature: f)
                : blobs.capable(gk, deviceID: deviceID, signer: signer, feature: f)
            XCTAssertEqual(read, b(c["valid"]), name)
        }
    }

    // MARK: folder files

    func test_the_window_and_pin_tables() throws {
        let doc = try vector()
        let gk = try gk1()
        let aID = try KeyringTests.identity("A").deviceID
        let aKey = try signerOf("A")
        let window = a(doc["window"]).map { o($0) }
        XCTAssertEqual(window.count, 8)
        for row in window {
            let folder = MemoryFolder()
            if b(row["v1"]) { try write(folder, "A", .documents, v2: false) }
            if b(row["v2"]) { try write(folder, "A", .documents, v2: true) }
            let pinned: Set<String> = b(row["pinned"]) ? ["documents"] : []
            let r = FolderBlobs(access: folder).groupCapable(gk, members: [aID], signers: [aID: aKey], feature: .documents,
                                                             pinned: pinned)
            XCTAssertEqual(r.capable, b(row["capable"]), "\(row)")
            XCTAssertEqual(r.allV2, b(row["v2"]), "\(row)")
        }
        let pinRows = a(doc["pin"]).map { o($0) }
        XCTAssertEqual(pinRows.count, 6)
        for row in pinRows {
            let folder = MemoryFolder()
            let others = a(row["others"]).map { s($0) }
            var ids = Set<String>()
            var signers: [String: String] = [:]
            for (who, kind) in zip(seeded.prefix(others.count), others) {
                if kind == "v1" { try write(folder, who, .documents, v2: false) }
                if kind == "v2" { try write(folder, who, .documents, v2: true) }
                let id = try KeyringTests.identity(who).deviceID
                ids.insert(id)
                signers[id] = try signerOf(who)
            }
            let allV2 = FolderBlobs(access: folder).groupCapable(gk, members: ids, signers: signers, feature: .documents,
                                                                 pinned: []).allV2
            XCTAssertEqual(!ids.isEmpty && allV2, b(row["pin"]), "\(row)")
        }
    }

    func test_files_copied_in_the_folder_never_count_as_another_kind_feature_or_device() throws {
        let folder = MemoryFolder()
        let blobs = FolderBlobs(access: folder)
        let gk = try gk1()
        let aID = try KeyringTests.identity("A").deviceID, bID = try KeyringTests.identity("B").deviceID
        let aKey = try signerOf("A"), bKey = try signerOf("B")
        func copy(_ from: (cap: String, sig: String), _ to: (cap: String, sig: String)) {
            folder.files[to.cap] = folder.files[from.cap]
            folder.files[to.sig] = folder.files[from.sig]
        }
        let docs2 = try XCTUnwrap(FolderBlobs.capV2Paths(aID, feature: .documents))
        let cols2 = try XCTUnwrap(FolderBlobs.capV2Paths(aID, feature: .collections))
        let docs1 = try XCTUnwrap(FolderBlobs.capPaths(aID, feature: .documents))
        // Documents second kind under the collections second-kind name, and under the first-kind name.
        try write(folder, "A", .documents, v2: true)
        XCTAssertTrue(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .documents))
        copy(docs2, cols2)
        XCTAssertFalse(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .collections))
        copy(docs2, docs1)
        XCTAssertFalse(blobs.capable(gk, deviceID: aID, signer: aKey, feature: .documents))
        copy(docs2, try XCTUnwrap(FolderBlobs.capPaths(aID, feature: .heir)))
        XCTAssertFalse(blobs.capable(gk, deviceID: aID, signer: aKey, heir: true))
        // A's file under B's name, with either key.
        copy(docs2, try XCTUnwrap(FolderBlobs.capV2Paths(bID, feature: .documents)))
        XCTAssertFalse(blobs.capableV2(gk, deviceID: bID, signer: bKey, feature: .documents))
        XCTAssertFalse(blobs.capableV2(gk, deviceID: bID, signer: aKey, feature: .documents))
        // A heartbeat (counter 0) and a zero-record view (counter 7) under the second-kind name, signed by A.
        let identityA = try KeyringTests.identity("A")
        for counter: Int64 in [0, 7] {
            let raw = try ViewFile.encode(key: gk, deviceID: aID, counter: counter, states: [],
                                          now: FixedClock(now: EngineTests.T0), random: DetRand("v\(counter)"))
            folder.files[docs2.cap] = raw
            folder.files[docs2.sig] = try ViewSignature.sign(raw, header: try ViewFile.decodeHeader(raw), identity: identityA)
            XCTAssertFalse(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .documents), "counter \(counter)")
        }
        // A format-2 (witness) file at the reserved counter, signed by A.
        let format2 = try ViewFile.encode(key: gk, deviceID: aID, counter: try XCTUnwrap(FeatureCapability.Feature.documents.v2Counter),
                                          states: [], now: FixedClock(now: EngineTests.T0), random: DetRand("f2"),
                                          vaultGeneration: 1, witness: [:])
        folder.files[docs2.cap] = format2
        folder.files[docs2.sig] = try ViewSignature.sign(format2, header: try ViewFile.decodeHeader(format2), identity: identityA)
        XCTAssertFalse(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .documents), "format 2")
        // A first-kind file under the second-kind name.
        try write(folder, "A", .documents, v2: false)
        copy(docs1, docs2)
        XCTAssertFalse(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .documents))
        // Heir has no second kind.
        XCTAssertNil(FolderBlobs.capV2Paths(aID, feature: .heir))
        XCTAssertFalse(blobs.capableV2(gk, deviceID: aID, signer: aKey, feature: .heir))
        XCTAssertThrowsError(try FeatureCapability.encodeV2(key: gk, identity: identityA, feature: .heir,
                                                            clock: FixedClock(now: EngineTests.T0), random: DetRand("h")))
    }

    func test_writers_refuse_the_reserved_counters() throws {
        XCTAssertNoThrow(try FeatureCapability.requireUnreserved(FeatureCapability.reservedCounterMin - 1))
        for c: Int64 in [FeatureCapability.reservedCounterMin, (1 << 53) - 4, (1 << 53) - 2, (1 << 53) - 1] {
            XCTAssertThrowsError(try FeatureCapability.requireUnreserved(c)) {
                XCTAssertEqual(($0 as? FolderSyncError)?.reason, "write-failed")
            }
        }
        // The witness file writer refuses them too.
        let (_, store, fs, _) = try FolderSyncTests().joined("cap2-witness")
        let state = try XCTUnwrap(store.snapshot.sync)
        XCTAssertThrowsError(try fs.encodeWitness(try gk1(), state, counter: FeatureCapability.reservedCounterMin, generation: 1,
                                                  witness: [:], clock: FixedClock(now: EngineTests.T0), random: DetRand("w")))
        XCTAssertNoThrow(try fs.encodeWitness(try gk1(), state, counter: FeatureCapability.reservedCounterMin - 1, generation: 1,
                                              witness: [:], clock: FixedClock(now: EngineTests.T0), random: DetRand("w")))
    }

    // MARK: the pin store

    func test_pins_are_off_in_the_shipped_code() throws {
        XCTAssertFalse(CapabilityPins.enabled, "off by default")
        let store = MemoryPinStore()
        XCTAssertFalse(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-1", features: ["documents"]))
        XCTAssertNil(store.data, "nothing is stored while pins are off")
        CapabilityPins.enabled = true
        XCTAssertTrue(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-1", features: ["documents"]))
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), ["documents"])
        CapabilityPins.enabled = false
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), [], "a stored pin is not read while off")
    }

    func test_pin_format_limits_and_fail_soft_reads() throws {
        CapabilityPins.enabled = true
        let store = MemoryPinStore()
        XCTAssertFalse(CapabilityPins.add(nil, groupID: Self.group, deviceID: "dev-1", features: ["documents"]))
        XCTAssertFalse(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-1", features: ["heir", "other"]))
        XCTAssertFalse(CapabilityPins.add(store, groupID: "not an id", deviceID: "dev-1", features: ["documents"]))
        XCTAssertNil(store.data)
        XCTAssertTrue(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-1", features: ["icons", "documents"]))
        XCTAssertEqual(try CanonicalJSON.parse(try XCTUnwrap(store.data)), .object([
            "version": .int(1),
            "pins": .object([Self.group: .object(["dev-1": .array([.string("documents"), .string("icons")])])]),
        ]))
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), ["documents", "icons"])
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-2"), [])
        XCTAssertEqual(CapabilityPins.load(nil, groupID: Self.group, deviceID: "dev-1"), [])
        // A failed write keeps the old bytes.
        let before = store.data
        store.failWrites = true
        XCTAssertFalse(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-1", features: ["collections"]))
        XCTAssertEqual(store.data, before)
        store.failWrites = false
        // Damaged, oversized or wrong-typed stores read as "no pin"; unknown features and bad ids are left out.
        let bad: [String] = [
            "{\"version\":1,\"pins\":", "[]", "{\"version\":2,\"pins\":{}}", "{\"version\":\"1\",\"pins\":{}}",
            "{\"version\":1,\"pins\":[]}", "{\"version\":1,\"pins\":{\"\(Self.group)\":[]}}",
            "{\"version\":1,\"pins\":{\"\(Self.group)\":{\"dev-1\":\"documents\"}}}",
            "{\"version\":1,\"pins\":{\"\(Self.group)\":{\"dev-1\":[\"heir\",1,null]}}}",
            "{\"version\":1,\"pins\":{\"\(Self.group)\":{\"bad id\":[\"documents\"]}}}",
        ]
        for text in bad {
            store.data = Array(text.utf8)
            XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), [], text)
        }
        store.data = Array("{\"version\":1,\"pins\":{\"\(Self.group)\":{\"dev-1\":[\"icons\",\"heir\",7]}}}".utf8)
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), ["icons"])
        var big = Array("{\"version\":1,\"pins\":{\"\(Self.group)\":{\"dev-1\":[\"icons\"]}}}".utf8)
        big += [UInt8](repeating: 0x20, count: CapabilityPins.maxBytes)
        store.data = big
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-1"), [], "oversized")
        // At most maxEntries (group, device) entries: past it no new one, an existing one still grows.
        store.data = nil
        for n in 0..<CapabilityPins.maxEntries {
            XCTAssertTrue(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-\(n)", features: ["documents"]))
        }
        XCTAssertFalse(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-new", features: ["documents"]))
        XCTAssertTrue(CapabilityPins.add(store, groupID: Self.group, deviceID: "dev-0", features: ["icons"]))
        XCTAssertEqual(CapabilityPins.load(store, groupID: Self.group, deviceID: "dev-0"), ["documents", "icons"])
    }

    func test_the_pin_file_is_fail_soft() throws {
        CapabilityPins.enabled = true
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-cap2-\(UUID().uuidString)", isDirectory: true)
        tmp = dir
        let file = FileCapabilityPinStore(url: dir.appendingPathComponent("sub", isDirectory: true)
            .appendingPathComponent(CapabilityPins.fileName))
        XCTAssertNil(file.read(), "missing")
        XCTAssertTrue(CapabilityPins.add(file, groupID: Self.group, deviceID: "dev-1", features: ["documents"]))
        XCTAssertEqual(CapabilityPins.load(file, groupID: Self.group, deviceID: "dev-1"), ["documents"])
        // A new instance reads the same file (an app restart).
        XCTAssertEqual(CapabilityPins.load(FileCapabilityPinStore(url: file.url), groupID: Self.group, deviceID: "dev-1"),
                       ["documents"])
        #if canImport(Darwin)
        let fresh = URL(fileURLWithPath: file.url.path)   // no cached resource values
        XCTAssertEqual(try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        #endif
        // A link to a valid file, a directory and an oversized file read as nothing.
        let link = FileCapabilityPinStore(url: dir.appendingPathComponent("link.json"))
        try FileManager.default.createSymbolicLink(at: link.url, withDestinationURL: file.url)
        XCTAssertNil(link.read())
        let folder = FileCapabilityPinStore(url: dir.appendingPathComponent("sub", isDirectory: true))
        XCTAssertNil(folder.read())
        try Data(repeating: 0x20, count: CapabilityPins.maxBytes + 1).write(to: file.url)
        XCTAssertNil(file.read())
        XCTAssertEqual(CapabilityPins.load(file, groupID: Self.group, deviceID: "dev-1"), [])
    }

    // MARK: a phone in a group

    /// The seeded epoch-1 folder (A, B and C) joined by a phone with documents and collections and a pin store.
    final class Phone {
        let folder: MemoryFolder
        let store = MemoryStore()
        let blobs = AttachmentSyncTests.MemoryBlobs()
        let pins = MemoryPinStore()
        var runs: Int64 = 0

        init() throws {
            folder = try FolderSyncTests.seededFolder()
            let pw = try KeyringTests.pwKey("1")
            _ = try fs().join(store: store, deviceName: "iPhone", random: DetRand("cap2|join"),
                              clock: FixedClock(now: EngineTests.T0 + 1000)) { _ in pw }
            XCTAssertNotNil(store.snapshot.sync)
        }

        var id: String { store.snapshot.sync!.deviceID }

        /// A new instance each time, as after an app restart: only `pins` carries the pin over.
        func fs(pinStore: Bool = true) throws -> FolderSync {
            try FolderSync(access: folder, installID: FolderSyncTests.install, attachmentBlobs: blobs, collections: true,
                           capabilityPins: pinStore ? pins : nil)
        }

        @discardableResult
        func run(pinStore: Bool = true) throws -> RunReport {
            let at = EngineTests.T0 + 1100 + 10 * runs
            runs += 1
            return try fs(pinStore: pinStore).runOnce(store: store, random: DetRand("cap2|run|\(runs)"), clock: FixedClock(now: at))
        }

        func pinned() -> Set<String> {
            CapabilityPins.load(pins, groupID: store.snapshot.sync!.groupID, deviceID: id)
        }

        func published() throws -> [String] {
            try ViewFile.decode(try XCTUnwrap(folder.files[FolderSyncTests.devPath(id)]), key: try FolderSyncTests.epoch1(),
                                expectedDeviceID: id).states.map(\.itemID)
        }

        /// A document item (its file in `blobs`); its id.
        func addDocument() throws -> String {
            let d = try AttachmentDocuments.make(data: Array("synthetic scan\n".utf8), fileName: "scan.pdf",
                                                 mimeType: "application/pdf", title: "Scan", now: EngineTests.T0,
                                                 random: DetRand("cap2|doc"), blobs: blobs)
            store.snapshot.records[d.id] = d.wrapper
            return d.id
        }
    }

    func test_the_phone_writes_both_kinds_and_pins_once_every_other_member_has_the_second() throws {
        CapabilityPins.enabled = true
        let p = try Phone()
        try p.run()
        let gk = try gk1()
        let own = Base64.encode(try XCTUnwrap(p.store.snapshot.sync).identity.signingPublicKey)
        let blobs = FolderBlobs(access: p.folder)
        for f: FeatureCapability.Feature in [.documents, .collections] {
            XCTAssertTrue(blobs.capable(gk, deviceID: p.id, signer: own, feature: f), "\(f) first kind")
            XCTAssertTrue(blobs.capableV2(gk, deviceID: p.id, signer: own, feature: f), "\(f) second kind")
        }
        XCTAssertNil(p.folder.files[try XCTUnwrap(FolderBlobs.capV2Paths(p.id, feature: .icons)).cap], "icons off")
        XCTAssertNil(p.folder.files[try XCTUnwrap(FolderBlobs.capPaths(p.id, feature: .heir)).cap + "2"], "no heir second kind")
        let doc = try p.addDocument()
        for who in seeded {
            try write(p.folder, who, .documents, v2: false)
            try write(p.folder, who, .collections, v2: false)
        }
        try p.run()
        XCTAssertTrue(try p.published().contains(doc), "first-kind files count while the window is open")
        XCTAssertEqual(p.pinned(), [])
        try write(p.folder, "A", .documents, v2: true)
        try write(p.folder, "B", .documents, v2: true)
        try p.run()
        XCTAssertEqual(p.pinned(), [], "C has only the first kind")
        XCTAssertNil(p.pins.data)
        try write(p.folder, "C", .documents, v2: true)
        try p.run()
        XCTAssertEqual(p.pinned(), ["documents"], "every other member has the second kind; collections stay open")
        XCTAssertTrue(try p.published().contains(doc))

        // The pin survives a restart (a new instance each run): C going back to the first kind only drops documents.
        try removeV2(p.folder, "C", .documents)
        try p.run()
        XCTAssertEqual(p.pinned(), ["documents"])
        XCTAssertFalse(try p.published().contains(doc), "a member with only a first-kind file no longer counts")
        let state = try XCTUnwrap(p.store.snapshot.sync)
        let others = Set(try seeded.map { try KeyringTests.identity($0).deviceID })
        XCTAssertTrue(blobs.groupCapable(gk, members: others, signers: state.viewSigners, feature: .collections,
                                         pinned: p.pinned()).capable, "the other features keep their window")
        XCTAssertNotNil(p.store.snapshot.records[doc], "the item is kept on the phone")

        // A damaged pin reopens the window; nothing is pinned again until every other member has the second kind.
        p.pins.data = Array("{\"version\":1,\"pins\":".utf8)
        try p.run()
        XCTAssertTrue(try p.published().contains(doc))
        XCTAssertEqual(p.pinned(), [])
        p.pins.data = nil
        try p.run()
        XCTAssertNil(p.pins.data, "a lost pin is not set again while C has only the first kind")
        try write(p.folder, "C", .documents, v2: true)
        try p.run()
        XCTAssertEqual(p.pinned(), ["documents"])
    }

    func test_a_group_with_one_older_member_never_pins() throws {
        CapabilityPins.enabled = true
        let p = try Phone()
        let doc = try p.addDocument()
        for who in seeded {
            try write(p.folder, who, .documents, v2: false)
            try write(p.folder, who, .collections, v2: false)
        }
        for who in ["A", "B"] {
            try write(p.folder, who, .documents, v2: true)
            try write(p.folder, who, .collections, v2: true)
        }
        for _ in 0..<3 { try p.run() }
        XCTAssertNil(p.pins.data, "nothing pinned while C writes only the first kind")
        XCTAssertTrue(try p.published().contains(doc), "today's behaviour: the first-kind file counts")
    }

    func test_without_a_pin_store_first_kind_files_always_count() throws {
        CapabilityPins.enabled = true
        let p = try Phone()
        let doc = try p.addDocument()
        for who in seeded {
            try write(p.folder, who, .documents, v2: false)
            try write(p.folder, who, .documents, v2: true)
        }
        try p.run(pinStore: false)
        try removeV2(p.folder, "C", .documents)
        try p.run(pinStore: false)
        XCTAssertTrue(try p.published().contains(doc))
        XCTAssertNil(p.pins.data)
    }

    func test_with_pins_off_a_run_stores_nothing_and_first_kind_files_count() throws {
        XCTAssertFalse(CapabilityPins.enabled, "off in the shipped code")
        let p = try Phone()
        let doc = try p.addDocument()
        for who in seeded {
            try write(p.folder, who, .documents, v2: false)
            try write(p.folder, who, .documents, v2: true)
            try write(p.folder, who, .collections, v2: false)
            try write(p.folder, who, .collections, v2: true)
        }
        try p.run()
        try p.run()
        XCTAssertNil(p.pins.data, "nothing is pinned while pins are off")
        XCTAssertTrue(try p.published().contains(doc))
        try removeV2(p.folder, "C", .documents)
        try p.run()
        XCTAssertNil(p.pins.data)
        XCTAssertTrue(try p.published().contains(doc), "the first-kind file still counts")
        // Both kinds were written by this phone.
        let own = Base64.encode(try XCTUnwrap(p.store.snapshot.sync).identity.signingPublicKey)
        XCTAssertTrue(FolderBlobs(access: p.folder).capableV2(try gk1(), deviceID: p.id, signer: own, feature: .documents))
        XCTAssertTrue(FolderBlobs(access: p.folder).capable(try gk1(), deviceID: p.id, signer: own, feature: .documents))
    }

    func test_a_run_never_reserves_a_counter_in_the_reserved_range() throws {
        let p = try Phone()
        try p.run()
        let last = FeatureCapability.reservedCounterMin - 1
        p.store.snapshot.sync!.ownCounter = FeatureCapability.reservedCounterMin - 2
        let first = "0d0d0d0d-0000-4000-8000-000000000001", second = "0d0d0d0d-0000-4000-8000-000000000002"
        p.store.snapshot.records[first] = CollectionCatalogTests.item(first)
        var r = try p.run()
        XCTAssertFalse(r.issues.contains { $0.kind == "counter-exhausted" }, "\(r.issues)")
        XCTAssertEqual(try ViewFile.decodeHeader(try XCTUnwrap(p.folder.files[FolderSyncTests.devPath(p.id)])).counter, last)
        p.store.snapshot.records[second] = CollectionCatalogTests.item(second)
        r = try p.run()
        XCTAssertTrue(r.issues.contains { $0.kind == "counter-exhausted" }, "\(r.issues)")
        XCTAssertEqual(try ViewFile.decodeHeader(try XCTUnwrap(p.folder.files[FolderSyncTests.devPath(p.id)])).counter, last,
                       "no view at a reserved counter")
        XCTAssertLessThan(try XCTUnwrap(p.store.snapshot.sync).ownCounter, FeatureCapability.reservedCounterMin)
    }

    // MARK: removal

    /// Desktop `test_removing_a_member_deletes_its_second_kind_files`, by rotation and by a plain drop: the first-kind
    /// files stay, as before.
    func test_removing_a_device_deletes_its_second_kind_capability_files() throws {
        let features: [FeatureCapability.Feature] = [.documents, .collections, .icons]
        for viaDrop in [false, true] {
            let t = try GroupCreateTests.Trio()
            let gk = try XCTUnwrap(t.a.snapshot.sync).groupKey()
            let removed = viaDrop ? t.cID : t.bID
            let kept = viaDrop ? t.bID : t.cID
            for (store, label) in [(t.b, "b"), (t.c, "c")] {
                let identity = try XCTUnwrap(store.snapshot.sync).identity
                let clock = FixedClock(now: GroupCreateTests.now)
                for f in features {
                    let v2 = try FeatureCapability.encodeV2(key: gk, identity: identity, feature: f, clock: clock,
                                                            random: DetRand("v2|\(label)|\(f)"))
                    let v2Paths = try XCTUnwrap(FolderBlobs.capV2Paths(identity.deviceID, feature: f))
                    try t.folder.writeAtomic(v2Paths.cap, v2.file)
                    try t.folder.writeAtomic(v2Paths.sig, v2.sig)
                    let v1 = try FeatureCapability.encode(key: gk, identity: identity, feature: f, clock: clock,
                                                          random: DetRand("v1|\(label)|\(f)"))
                    let v1Paths = try XCTUnwrap(FolderBlobs.capPaths(identity.deviceID, feature: f))
                    try t.folder.writeAtomic(v1Paths.cap, v1.file)
                    try t.folder.writeAtomic(v1Paths.sig, v1.sig)
                }
            }
            if viaDrop {
                _ = try DropFolderTests.drop(t, [removed])
            } else {
                _ = try t.fsA.rotate(store: t.a, newPassword: GroupCreateTests.newPassword, remove: [removed], keep: nil,
                                     random: DetRand("ra"), clock: FixedClock(now: GroupCreateTests.now + 20),
                                     derive: GroupCreateTests.cheapKDF)
            }
            for f in features {
                let gone = try XCTUnwrap(FolderBlobs.capV2Paths(removed, feature: f))
                XCTAssertFalse(t.folder.exists(gone.cap), "\(f) drop: \(viaDrop)")
                XCTAssertFalse(t.folder.exists(gone.sig), "\(f) drop: \(viaDrop)")
                XCTAssertTrue(t.folder.exists(try XCTUnwrap(FolderBlobs.capPaths(removed, feature: f)).cap),
                              "\(f) first kind left as before (drop: \(viaDrop))")
                XCTAssertTrue(t.folder.exists(try XCTUnwrap(FolderBlobs.capV2Paths(kept, feature: f)).cap),
                              "\(f) kept member (drop: \(viaDrop))")
            }
        }
    }
}
