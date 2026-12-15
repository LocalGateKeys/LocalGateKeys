import XCTest
@testable import LGKCore

/// A share run reports its own view rewritten by another key holder at the same counter, as the personal run does.
final class ShareOwnFileRewrittenTests: XCTestCase {
    func test_own_view_rewritten_unsigned_at_the_same_counter_is_reported_and_taken_back() throws {
        let s = try ShareRunnerTests.Share()
        try ShareRunnerTests.put(s.owner, ShareRunnerTests.itemA, "A", body: "shared text", in: [s.cid])
        try s.connect()
        let record = try s.record(s.member)
        let st = record.state
        XCTAssertEqual(st.viewSigners[st.deviceID], Base64.encode(st.identity.signingPublicKey),
                       "the member wrote a signed view before")
        let path = try XCTUnwrap(FolderLayout.deviceFile(st.deviceID))
        let gk = try XCTUnwrap(try ShareGroups.viewKey(of: record))
        let published = try XCTUnwrap(s.folder.files[path])
        let view = try ViewFile.decode(published, key: gk, expectedDeviceID: st.deviceID)
        XCTAssertEqual(view.header.counter, st.ownCounter)
        // Another holder of the content key writes the member's file at the same counter, without its signature.
        s.folder.files[path] = try ViewFile.encode(key: gk, deviceID: st.deviceID, counter: st.ownCounter, states: view.states,
                                                   now: FixedClock(now: s.clock), random: ShareRunnerTests.random)
        s.folder.files[try XCTUnwrap(FolderLayout.signatureFile(st.deviceID))] = nil
        let r = try s.run(s.member)
        XCTAssertTrue(ShareRunnerTests.kinds(r).contains("own-file-rewritten"))
        XCTAssertEqual(try s.record(s.member).state.ownCounter, st.ownCounter + 1, "the member writes its file again")
    }
}
