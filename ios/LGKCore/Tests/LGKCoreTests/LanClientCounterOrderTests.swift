import XCTest
@testable import LGKCore

/// The client stores the responder's hello counter only after the whole reply checked out.
final class LanClientCounterOrderTests: XCTestCase {
    /// A responder holding B's identity that answers the client's hello with a valid hello for another session id.
    final class OtherSessionConnection: LanConnection, @unchecked Sendable {
        let b: DeviceIdentity
        init(b: DeviceIdentity) { self.b = b }
        func exchange(_ frame: [UInt8]) async throws -> [UInt8] {
            let opened = try SealedHello.openInitiator(try LanTransport.decodeFrame(frame), identity: b)
            defer { opened.context.wipe() }
            let h = opened.hello
            var other = h.sessionID
            other[0] ^= 0xFF
            let mine = try SessionHello.make(identity: b, groupID: LanTests.groupID, sessionID: other, counter: 5,
                                             random: SystemRandomSource(), version: h.version)
            return try LanTransport.encodeFrame(try SealedHello.sealResponder(mine, context: opened.context))
        }
    }

    func test_hello_for_another_session_leaves_the_peer_counter_unchanged() async throws {
        let t = LanTests()
        let a = try t.identity("A"), b = try t.identity("B")
        let store = MemoryCounterStore()
        let client = LanClient(identity: a, groupKey: try t.groupKey(),
                               counters: HelloCounterSource(store: store, clock: FixedClock(now: 0)),
                               random: SystemRandomSource(), clock: FixedClock(now: 0))
        do {
            _ = try await client.request(Array("ping".utf8), peer: try t.pinned("B"), connection: OtherSessionConnection(b: b))
            XCTFail("a hello for another session must be refused")
        } catch let e as LanTransportError {
            XCTAssertEqual(e, .authentication("Session hello is bound to another session"))
        }
        XCTAssertNil(store.inbound[b.deviceID], "the refused hello's counter is not stored")
        XCTAssertEqual(try store.lastAcceptedCounter(peer: b.deviceID), 0)
    }
}
