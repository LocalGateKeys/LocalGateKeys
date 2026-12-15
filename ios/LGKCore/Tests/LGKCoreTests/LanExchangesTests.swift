import XCTest
@testable import LGKCore

/// One Wi-Fi exchange at a time per pair of devices (`LanExchanges`; desktop tests/test_lan_exchanges.py).
final class LanExchangesTests: XCTestCase {
    final class Clock: @unchecked Sendable { var now = 100.0 }

    func testRules() {
        let clock = Clock()
        let ex = LanExchanges(monotonic: { clock.now })
        XCTAssertTrue(ex.begin(own: "me", peer: "x"))
        XCTAssertFalse(ex.serve(own: "me", peer: "x"))   // own exchange in flight: busy
        XCTAssertTrue(ex.serve(own: "me", peer: "y"))
        XCTAssertFalse(ex.begin(own: "me", peer: "x"))   // one at a time
        ex.end(own: "me", peer: "x")
        XCTAssertTrue(ex.serve(own: "me", peer: "x"))
        XCTAssertFalse(ex.begin(own: "me", peer: "x"))   // serving x: no own exchange with it now
        clock.now += LanExchanges.serveQuietSeconds + 0.1
        XCTAssertTrue(ex.begin(own: "me", peer: "x"))
        XCTAssertTrue(ex.begin(own: "other-vault", peer: "x"))
    }

    func testResponderAnswersBusyWhileItsOwnExchangeIsInFlight() throws {
        let base = LanResponderTests()
        let a = try base.lanPeer("A")
        let store = try base.storeB(peers: [a])
        let ex = LanExchanges()
        let r = LanResponder(store: store, installID: LanResponderTests.install,
                             counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: 0)),
                             random: SystemRandomSource(), clock: FixedClock(now: base.t0), ownName: { "Mac" }, exchanges: ex)
        let b = try base.identity("B").deviceID
        XCTAssertTrue(ex.begin(own: b, peer: a.deviceID))
        let busy = try LanMessages.parse(r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "X"))))
        XCTAssertEqual(busy, .error(reason: LanExchanges.busyReason))
        XCTAssertEqual(store.commits, 0)
        ex.end(own: b, peer: a.deviceID)
        let ok = try LanMessages.parse(r.serve(peer: a, request: try LanMessages.encode(.name(deviceID: a.deviceID, name: "X"))))
        XCTAssertEqual(ok, .name(deviceID: b, name: "Mac"))
        XCTAssertFalse(ex.begin(own: b, peer: a.deviceID))   // just served a
    }
}
