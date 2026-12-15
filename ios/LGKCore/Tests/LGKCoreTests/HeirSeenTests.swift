import XCTest
@testable import LGKCore

/// The waiting period counts from the owner's first sight of a request (seen files; desktop `tests/test_heir_seen.py`,
/// Android `HeirSeenTest.kt`), and the shared vectors in tests/vectors/heir/seen_v1.json.
final class HeirSeenTests: XCTestCase {
    private typealias V = HeirVectors

    private static let seenVectors: [String: JSONValue] = {
        guard let raw = try? Data(contentsOf: Vectors.shared("heir/seen_v1.json")),
              case .object(let o)? = try? CanonicalJSON.parse(Array(raw)) else { return [:] }
        return o
    }()

    private var sv: [String: JSONValue] { Self.seenVectors }
    private var planID: String { V.s("plan_id") }
    private var dir: String { "LocalGateKeys Emergency/\(planID)" }
    private let day = HeirFlow.day
    private var now0: Int64 { V.int(V.data["created"]) + 100 }
    private let random = SystemRandomSource()
    private var counter = 0

    /// A missing or unparsable vector file, or an emptied list a test loops over, fails every test here on its own.
    override func setUpWithError() throws {
        try super.setUpWithError()
        guard !V.data.isEmpty else { return XCTFail("tests/vectors/heir/v1.json is missing or unreadable") }
        guard !sv.isEmpty else { return XCTFail("tests/vectors/heir/seen_v1.json is missing or unreadable") }
        for key in ["cases", "status"] { XCTAssertFalse(V.arr(sv[key]).isEmpty, "seen vector list \(key) is missing or empty") }
        XCTAssertEqual(V.str(sv["plan_id"]), planID, "the seen vectors use the plan of v1.json")
    }

    private var plan: HeirPlan {
        get throws {
            var r = V.obj(V.data["synced"])
            r["denied"] = .array([])
            return try Heir.parsePlan(.object(r))
        }
    }

    private var identity: RequesterIdentity {
        get throws {
            let r = V.obj(V.data["requester"])
            return try RequesterIdentity(signingSeed: Vectors.hex(V.str(r["signing_seed"])), boxKey: Vectors.hex(V.str(r["box_key"])))
        }
    }

    /// Files a request from the first holder at `created`; returns its id.
    private func request(_ f: HeirFolder, _ created: Int64) throws -> String {
        let path = try HeirFlow.requestAccess(f, shard: V.packages[0], identity: try identity, now: created, random: random)
        let name = path.split(separator: "/").last.map(String.init) ?? ""
        return String(name.dropFirst("request-".count).dropLast(HeirFlow.requestSuffix.count))
    }

    private func status(_ f: HeirFolder, _ now: Int64) throws -> HeirStatus {
        try HeirFlow.requestStatus(f, packages: Array(V.packages.prefix(2)), identity: try identity, now: now)
    }

    private func seenPath(_ rid: String) -> String { "\(dir)/seen-\(rid)\(HeirFlow.seenSuffix)" }

    private func id(_ n: Int) -> String { String(format: "00000000-0000-4000-8000-%012lx", n) }

    /// A seen file signed by `seed` (the plan key by default), with `change` over a valid payload and `drop` removed.
    private func signedSeen(_ change: [String: JSONValue], drop: String? = nil, seed: [UInt8]? = nil) throws -> [UInt8] {
        var payload: [String: JSONValue] = [
            "kind": .string(HeirFlow.seenKind), "plan_id": .string(planID), "request_id": .string(""), "first_seen": .int(now0),
        ]
        payload.merge(change) { _, new in new }
        if let drop { payload.removeValue(forKey: drop) }
        counter += 1
        return try Envelope.seal(format: Heir.format, version: Heir.version, packageID: id(counter), sender: "",
                                 payload: payload, seed: seed ?? V.hex("signing_seed"))
    }

    private func reason(_ body: () throws -> Any) -> String? {
        do { _ = try body(); return nil } catch let e as HeirFlowError { return e.reason } catch { return "other" }
    }

    // MARK: the requester

    func testABackdatedRequestWaitsFromTheOwnersFirstSight() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        XCTAssertEqual(try status(f, now0 + 8 * day).state, "no-backup") // today's rule without a seen file
        let pending = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        XCTAssertEqual(pending.requests.map(\.daysLeft), [7])
        XCTAssertTrue(pending.seenChanged)
        XCTAssertEqual(pending.seen, [HeirSeen(requestID: rid, firstSeen: now0 + 5 * day)])
        XCTAssertEqual(HeirFlow.readSeen(folder.files[seenPath(rid)], signer: try plan.signer, planID: planID),
                       HeirSeen(requestID: rid, firstSeen: now0 + 5 * day))
        let s = try status(f, now0 + 8 * day)
        XCTAssertEqual(s.state, "waiting")
        XCTAssertEqual(s.daysLeft, 4)
        let two = Array(V.packages.prefix(2)), who = try identity, at = now0 + 8 * day
        XCTAssertEqual(reason { try HeirFlow.recoverEntropy(f, packages: two, identity: who, now: at) }, "waiting")
        XCTAssertEqual(try status(f, now0 + 12 * day).state, "no-backup")
    }

    func testARequestSeenBeforeItsOwnTimeCountsFromItsOwnTime() throws {
        let f = HeirFolder(access: MemoryFolder())
        _ = try request(f, now0 + 3 * day) // the requester's clock is ahead
        XCTAssertEqual(try HeirFlow.pending(plan: try plan, folder: f, now: now0 + day, random: random).requests.map(\.daysLeft), [9])
        XCTAssertEqual(try status(f, now0 + 9 * day).daysLeft, 1)
    }

    func testAFolderWithoutSeenFilesBehavesAsBefore() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        _ = try request(f, now0 + day)
        XCTAssertEqual(try status(f, now0 + 2 * day).daysLeft, 6)
        XCTAssertEqual(try status(f, now0 + 8 * day).state, "no-backup")
        XCTAssertFalse(folder.files.keys.contains { $0.contains("/seen-") })
    }

    func testTheEarliestValidSeenFileWinsOnTheRequesterSide() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        let first = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        let copy = "\(dir)/seen-\(rid) (1)\(HeirFlow.seenSuffix)"
        folder.files[copy] = try signedSeen(["request_id": .string(rid), "first_seen": .int(now0 + 2 * day)])
        XCTAssertEqual(try status(f, now0 + 8 * day).daysLeft, 1)
        // The owner adopts the earlier sight (another of its devices) and writes it under the request's own name.
        let again = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 8 * day, random: random, seen: first.seen)
        XCTAssertEqual(again.requests.map(\.daysLeft), [1])
        XCTAssertEqual(again.seen.first(where: { $0.requestID == rid })?.firstSeen, now0 + 2 * day)
        folder.files.removeValue(forKey: copy)
        XCTAssertEqual(try status(f, now0 + 8 * day).daysLeft, 1)
    }

    func testTheOwnNameSeenFileIsReadBeforeTheScanCap() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        _ = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        // Junk seen names that sort before the real one fill the scan cap.
        for i in 0..<(HeirFlow.maxScan + 10) { folder.files["\(dir)/seen-\(id(i))\(HeirFlow.seenSuffix)"] = Array("{}".utf8) }
        XCTAssertEqual(try status(f, now0 + 8 * day).daysLeft, 4)
        XCTAssertEqual(try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 8 * day, random: random).requests.map(\.daysLeft), [4])
        XCTAssertGreaterThan(rid, id(HeirFlow.maxScan + 10))
    }

    func testInvalidSeenFilesAreIgnored() throws {
        let n = now0, d = day
        let early = JSONValue.int(n + d)
        let otherSeed = [UInt8](repeating: 7, count: 32)
        let maxFile = HeirFlow.maxFile
        let cases: [(String, (String) throws -> [UInt8])] = [
            ("other-key", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": early], seed: otherSeed) }),
            ("other-plan", { rid in
                try self.signedSeen(["request_id": .string(rid), "first_seen": early,
                                     "plan_id": .string("00000000-0000-4000-8000-000000000001")])
            }),
            ("other-request", { _ in
                try self.signedSeen(["request_id": .string("00000000-0000-4000-8000-000000000002"), "first_seen": early])
            }),
            ("extra-field", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": early, "created": early]) }),
            ("missing-field", { rid in try self.signedSeen(["request_id": .string(rid)], drop: "first_seen") }),
            ("oversized", { rid in
                let good = try self.signedSeen(["request_id": .string(rid), "first_seen": early])
                return Array(good.dropLast()) + [UInt8](repeating: 0x20, count: maxFile + 1) + [good[good.count - 1]]
            }),
            ("string-time", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": .string("\(n + d)")]) }),
            ("float-time", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": .float(Double(n + d) + 0.5)]) }),
            ("bool-time", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": .bool(true)]) }),
            ("negative-time", { rid in try self.signedSeen(["request_id": .string(rid), "first_seen": .int(-1)]) }),
            ("deny-kind", { rid in
                try self.signedSeen(["request_id": .string(rid), "first_seen": early, "kind": .string(HeirFlow.denyKind)])
            }),
        ]
        for (name, make) in cases {
            let folder = MemoryFolder()
            let f = HeirFolder(access: folder)
            let rid = try request(f, now0)
            let first = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
            folder.files["\(dir)/seen-\(rid) (1)\(HeirFlow.seenSuffix)"] = try make(rid)
            XCTAssertEqual(try status(f, now0 + 8 * day).daysLeft, 4, name)
            let again = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 8 * day, random: random, seen: first.seen)
            XCTAssertEqual(again.requests.map(\.daysLeft), [4], name)
            XCTAssertEqual(again.seen.first(where: { $0.requestID == rid })?.firstSeen, now0 + 5 * day, name)
        }
    }

    // MARK: the owner

    func testTheRememberedSightNeverMovesAndTheListUsesIt() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        let first = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        // Kept as the app keeps it (canonical JSON in its sealed local state), read back as after a restart.
        let record = Heir.seenRecord(planID: planID, seen: Heir.mergeSeen(stored: [], incoming: first.seen))
        let reread = try CanonicalJSON.parse(try CanonicalJSON.encode(record, dialect: .utf8))
        let stored = Heir.parseSeen(reread, planID: planID)
        XCTAssertEqual(stored, [HeirSeen(requestID: rid, firstSeen: now0 + 5 * day)])
        let again = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 6 * day, random: random, seen: stored)
        XCTAssertEqual(again.requests.map(\.daysLeft), [6])
        XCTAssertFalse(again.seenChanged)
        // A later seen file in the folder does not move it, and is written back with the remembered time.
        folder.files[seenPath(rid)] = try signedSeen(["request_id": .string(rid), "first_seen": .int(now0 + 6 * day)])
        let third = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 7 * day, random: random, seen: stored)
        XCTAssertEqual(third.requests.map(\.daysLeft), [5])
        XCTAssertEqual(third.seen, stored)
        XCTAssertEqual(HeirFlow.readSeen(folder.files[seenPath(rid)], signer: try plan.signer, planID: planID)?.firstSeen,
                       now0 + 5 * day)
        // A later time handed in never replaces an earlier stored one.
        XCTAssertEqual(Heir.mergeSeen(stored: stored, incoming: [HeirSeen(requestID: rid, firstSeen: now0 + 9 * day)]), stored)
    }

    func testADeletedSeenFileIsWrittenAgainWithTheSameTime() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        let first = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        folder.files.removeValue(forKey: seenPath(rid))
        XCTAssertEqual(try status(f, now0 + 8 * day).state, "no-backup") // gone: its own time again
        _ = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 7 * day, random: random, seen: first.seen)
        XCTAssertEqual(HeirFlow.readSeen(folder.files[seenPath(rid)], signer: try plan.signer, planID: planID),
                       HeirSeen(requestID: rid, firstSeen: now0 + 5 * day))
        XCTAssertEqual(try status(f, now0 + 8 * day).daysLeft, 4)
    }

    func testDenyStillWinsAndGrantNowStillSkipsTheWait() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        _ = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 5 * day, random: random)
        try HeirFlow.grantNow(plan: try plan, folder: f, requestID: rid, phrase: V.s("phrase"), now: now0 + 5 * day, random: random)
        let granted = try status(f, now0 + 5 * day)
        XCTAssertTrue(granted.granted)
        XCTAssertEqual(granted.state, "no-backup") // no wait; the backup rule is unchanged
        try HeirFlow.deny(plan: try plan, folder: f, requestID: rid, now: now0 + 5 * day, random: random)
        XCTAssertEqual(try status(f, now0 + 30 * day).state, "denied")
        XCTAssertTrue(try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 30 * day, random: random).requests.isEmpty)
        XCTAssertNotNil(folder.files[seenPath(rid)])
    }

    func testEntriesGoOnceTheRequestIsGoneAndTheListIsBounded() throws {
        let folder = MemoryFolder()
        let f = HeirFolder(access: folder)
        let rid = try request(f, now0)
        let first = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + day, random: random)
        folder.files.removeValue(forKey: "\(dir)/request-\(rid)\(HeirFlow.requestSuffix)")
        let after = try HeirFlow.pending(plan: try plan, folder: f, now: now0 + 2 * day, random: random, seen: first.seen)
        XCTAssertTrue(after.seenChanged)
        XCTAssertTrue(after.seen.isEmpty)
        // A folder that cannot be listed drops nothing.
        let unreadable = try HeirFlow.pending(plan: try plan, folder: HeirFolder(access: MemoryFolder()), now: now0 + 2 * day,
                                              random: random, seen: first.seen)
        XCTAssertFalse(unreadable.seenChanged)
        XCTAssertEqual(unreadable.seen, first.seen)
        let many = (0..<(Heir.seenLimit + 3)).map { HeirSeen(requestID: id($0), firstSeen: now0 + Int64($0)) }
        let merged = Heir.mergeSeen(stored: [], incoming: many)
        XCTAssertEqual(merged.count, Heir.seenLimit)
        XCTAssertEqual(merged, Array(many.suffix(Heir.seenLimit)))
    }

    func testADamagedOrOtherPlansRecordReadsAsEmpty() throws {
        let rid = "00000000-0000-4000-8000-000000000003"
        let good = Heir.seenRecord(planID: planID, seen: [HeirSeen(requestID: rid, firstSeen: now0)])
        XCTAssertEqual(Heir.parseSeen(good, planID: planID), [HeirSeen(requestID: rid, firstSeen: now0)])
        XCTAssertTrue(Heir.parseSeen(good, planID: "00000000-0000-4000-8000-000000000004").isEmpty)
        func edit(_ change: (inout [String: JSONValue]) -> Void) -> JSONValue {
            var o = V.obj(good)
            change(&o)
            return .object(o)
        }
        let entry = JSONValue.object(["request_id": .string(rid), "first_seen": .int(1)])
        let bad: [JSONValue?] = [
            edit { $0["extra"] = .int(1) },
            edit { $0["version"] = .int(2) },
            edit { $0["plan_id"] = nil },
            edit { $0["seen"] = .array([.object(["request_id": .string("x"), "first_seen": .int(1)])]) },
            edit { $0["seen"] = .array([.object(["request_id": .string(rid), "first_seen": .bool(true)])]) },
            edit { $0["seen"] = .array([.object(["request_id": .string(rid), "first_seen": .int(-1)])]) },
            edit { $0["seen"] = .array([.object(["request_id": .string(rid)])]) },
            edit { $0["seen"] = .array(Array(repeating: entry, count: Heir.seenLimit + 1)) },
            .array([]),
            nil,
        ]
        for b in bad { XCTAssertTrue(Heir.parseSeen(b, planID: planID).isEmpty, String(describing: b)) }
    }

    func testSeenFilesAreHeirFiles() {
        XCTAssertTrue(HeirFlow.isHeirFile("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen"))
        XCTAssertTrue(HeirFlow.isSeenName("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48 (1).lgkheirseen"))
        XCTAssertFalse(HeirFlow.isSeenName("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48.lgkheirseen.txt"))
        XCTAssertFalse(HeirFlow.isSeenName("seen-6e2f0b4d-8c3a-4d91-be52-3b7f9a1c0d48/x.lgkheirseen"))
    }

    // MARK: the shared vectors

    func testTheSeenFileIsRemadeByteForByte() throws {
        let seen = V.obj(sv["seen"])
        let file = V.str(seen["data"])
        let data = try HeirFlow.seenBytes(plan: try plan, requestID: V.str(V.obj(sv["request"])["id"]),
                                          firstSeen: V.int(seen["first_seen"]), packageID: V.str(seen["id"]),
                                          sign: V.signature(of: file))
        XCTAssertEqual(data, Array(file.utf8))
        XCTAssertEqual(V.str(sv["signer"]), Envelope.b64e(try Envelope.publicKey(seed: V.hex("signing_seed"))))
    }

    func testTheSeenVectorsReadAsTheDesktopReadsThem() throws {
        let vectorSigner = try Envelope.b64d(sv["signer"], size: 32)
        let vectorPlan = V.str(sv["plan_id"])
        let r = V.obj(sv["request"])
        let rid = V.str(r["id"])
        let cases = V.arr(sv["cases"]).map { V.obj($0) }
        var earliest: Int64?
        for c in cases {
            let name = V.str(c["name"])
            let found = HeirFlow.readSeen(Array(V.str(c["data"]).utf8), signer: vectorSigner, planID: vectorPlan)
            if c["valid"] == .bool(true) {
                XCTAssertEqual(found, HeirSeen(requestID: V.str(c["request_id"]), firstSeen: V.int(c["first_seen"])), name)
            } else {
                XCTAssertNil(found, name)
            }
            // Counted: valid, under a seen file name, and for the vector's request.
            let counts = found != nil && HeirFlow.isSeenName(V.str(c["file"])) && found?.requestID == rid
            XCTAssertEqual(counts, c["counts"] == .bool(true), name)
            if counts, let at = found?.firstSeen { earliest = min(at, earliest ?? at) }
        }
        XCTAssertEqual(earliest, V.int(sv["earliest_first_seen"]))
        XCTAssertEqual(HeirFlow.waitStart(V.int(r["created"]), V.int(sv["earliest_first_seen"])), V.int(sv["effective_start"]))
        for expected in V.arr(sv["status"]).map({ V.obj($0) }) {
            let folder = MemoryFolder()
            folder.files["\(dir)/\(V.str(r["file"]))"] = Array(V.str(V.obj(V.data["request"])["data"]).utf8)
            if expected["with_seen"] == .bool(true) {
                for c in cases { folder.files["\(dir)/\(V.str(c["file"]))"] = Array(V.str(c["data"]).utf8) }
            }
            let s = try HeirFlow.requestStatus(HeirFolder(access: folder), packages: Array(V.packages.prefix(2)),
                                               identity: try identity, now: V.int(expected["now"]))
            XCTAssertEqual(s.state, V.str(expected["state"]), "\(expected)")
            XCTAssertEqual(Int64(s.daysLeft), V.int(expected["days_left"]), "\(expected)")
        }
    }
}
