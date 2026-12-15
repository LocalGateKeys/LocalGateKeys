import XCTest
@testable import LGKCore

/// Device names over Wi-Fi sync (`LanMessage.name`, docs/formats/LAN_SYNC_V3.md section 5; desktop tests/test_lan_names.py).
final class LanNamesTests: XCTestCase {
    let base = LanResponderTests()

    func responder(_ store: MemoryStore, own: String? = "Mac", licenceOnly: Bool = false) -> LanResponder {
        LanResponder(store: store, installID: LanResponderTests.install,
                     counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: 0)),
                     random: SystemRandomSource(), clock: FixedClock(now: base.t0), licenceOnly: { licenceOnly },
                     ownName: { own })
    }

    func unnamed(_ who: String) throws -> LanPeer {
        var p = try base.lanPeer(who)
        p.name = nil   // paired by a build before names were sent
        return p
    }

    func name(_ store: MemoryStore, _ id: String) -> String? { LanPeers.entry(store.snapshot.sync!, id)?.name }

    func testMessageRoundTripsAndBadNamesAreBadMessages() throws {
        let m = LanMessage.name(deviceID: "dev-1", name: "Office PC")
        XCTAssertEqual(try LanMessages.parse(try LanMessages.encode(m)), m)
        XCTAssertEqual(String(decoding: try LanMessages.encode(m), as: UTF8.self),
                       #"{"device_id":"dev-1","name":"Office PC","type":"name"}"#)
        for bad in [#"{"device_id":"d","name":"","type":"name"}"#, #"{"device_id":"d","name":"a\nb","type":"name"}"#,
                    #"{"device_id":"d","name":"\#(String(repeating: "x", count: 65))","type":"name"}"#,
                    #"{"device_id":"d","name":5,"type":"name"}"#, #"{"name":"x","type":"name"}"#,
                    #"{"device_id":"","name":"x","type":"name"}"#, #"{"device_id":"d","extra":1,"name":"x","type":"name"}"#] {
            XCTAssertThrowsError(try LanMessages.parse(Array(bad.utf8))) { XCTAssertEqual($0 as? LanSyncError, LanSyncError("bad-message"), bad) }
        }
    }

    func testOldPairingGetsTheNameAndARenameArrives() throws {
        let a = try unnamed("A")
        let store = try base.storeB(peers: [a])
        let r = responder(store)
        let reply = try LanMessages.parse(r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "Office PC"))))
        XCTAssertEqual(reply, .name(deviceID: try base.identity("B").deviceID, name: "Mac"))
        XCTAssertEqual(name(store, a.deviceID), "Office PC")
        _ = r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "Study PC")))
        XCTAssertEqual(name(store, a.deviceID), "Study PC")
        let commits = store.commits
        _ = r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "Study PC")))
        XCTAssertEqual(store.commits, commits)   // unchanged: nothing written
    }

    func testANameClaimedForAnotherDeviceIsIgnored() throws {
        let a = try unnamed("A"), c = try unnamed("C")
        let store = try base.storeB(peers: [a, c])
        let reply = try LanMessages.parse(responder(store).serve(peer: a, request: try LanMessages.encode(.name(deviceID: c.deviceID, name: "Forged"))))
        XCTAssertEqual(reply, .name(deviceID: try base.identity("B").deviceID, name: "Mac"))
        XCTAssertNil(name(store, c.deviceID))
        XCTAssertNil(name(store, a.deviceID))
    }

    func testWithoutAnOwnNameOrLicenceOnlyItAnswersLikeAnOlderApp() throws {
        let a = try unnamed("A")
        for r in [responder(try base.storeB(peers: [a]), own: nil), responder(try base.storeB(peers: [a]), licenceOnly: true)] {
            XCTAssertEqual(try LanMessages.parse(r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "X")))),
                           .error(reason: "bad-message"))
        }
    }

    func testNamingRules() throws {
        let a = try unnamed("A")
        let state = try base.storeB(peers: [a]).snapshot.sync!
        XCTAssertNil(LanPeers.naming(a.deviceID, "", in: state))
        XCTAssertNil(LanPeers.naming("not-listed", "X", in: state))
        XCTAssertEqual(LanPeers.naming(a.deviceID, "X", in: state).flatMap { LanPeers.entry($0, a.deviceID)?.name }, "X")
        let (revoked, _) = LanPeers.revoking(a.deviceID, in: state)
        XCTAssertNil(LanPeers.naming(a.deviceID, "X", in: revoked))
    }

    func testSharedVectors() throws {
        let doc = try CanonicalJSON.parse(Array(Vectors.data("lan/v3/names.json")))
        guard case .object(let o) = doc, case .array(let cases)? = o["messages"] else { return XCTFail("names.json") }
        XCTAssertEqual(cases.count, 10, "names.json messages")
        for c in cases {
            guard case .object(let c) = c else { return XCTFail("a names.json message is not an object") }
            guard case .string(let text)? = c["text"], case .string(let verdict)? = c["verdict"] else { return XCTFail() }
            let parsed = try? LanMessages.parse(Array(text.utf8))
            if verdict == "ok" {
                guard case .name? = parsed else { return XCTFail(text) }
            } else {
                XCTAssertNil(parsed, text)
            }
        }
        guard case .array(let scenarios)? = o["scenarios"] else { return XCTFail("scenarios") }
        let who = Dictionary(uniqueKeysWithValues: try ["A", "C"].map { (try base.identity($0).deviceID, $0) })
        XCTAssertEqual(scenarios.count, 4, "names.json scenarios")
        for sc in scenarios {
            guard case .object(let sc) = sc else { return XCTFail("a names.json scenario is not an object") }
            if sc["older"] == .bool(true) { continue }   // an older build: nothing here to replay
            guard case .object(let before)? = sc["stored_before"], case .object(let after)? = sc["stored_after"],
                  case .string(let peerID)? = sc["peer"], case .object(let msg)? = sc["message"], case .object(let reply)? = sc["reply"],
                  case .string(let replyName)? = reply["name"] else { return XCTFail() }
            var peers: [LanPeer] = []
            for (id, name) in before.sorted(by: { $0.key < $1.key }) {
                var p = try base.lanPeer(who[id]!)
                if case .string(let n) = name { p.name = n } else { p.name = nil }
                peers.append(p)
            }
            let store = try base.storeB(peers: peers)
            let peer = peers.first { $0.deviceID == peerID }!
            let raw = try CanonicalJSON.encode(.object(msg), dialect: .ascii)
            let answer = try LanMessages.parse(responder(store, own: replyName).serve(peer: peer, request: raw))
            XCTAssertEqual(answer, .name(deviceID: try base.identity("B").deviceID, name: replyName))
            for (id, name) in after {
                let want: String? = { if case .string(let n) = name { return n }; return nil }()
                XCTAssertEqual(self.name(store, id), want, "\(sc["case"]!)")
            }
        }
    }
}
