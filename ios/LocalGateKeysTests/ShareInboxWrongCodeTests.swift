import XCTest
import AppShared
@testable import LocalGateKeys

/// The wrong-code limit holds when the same package is delivered again or the app relaunches, and the code is
/// checked off the main actor.
@MainActor
final class ShareInboxWrongCodeTests: XCTestCase {
    let code = "maple river onion seven lamp quote"
    let wrong = "maple river onion seven lamp quick"
    let now: Int64 = 1_800_000_000
    var dir: URL!

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-share-wrong-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDown() async throws { try? FileManager.default.removeItem(at: dir) }

    private func package() throws -> String {
        let item: [String: JSONValue] = [
            "id": .string("6f8a9a52-4d0b-4b87-8f3c-0a4f9d7b2c10"), "kind": .string("note"), "title": .string("Shared note"),
            "created_at": .int(1_799_000_000), "updated_at": .int(1_799_000_000), "tags": .array([]),
            "payload": .object(["body": .string("hello"), "fields": .array([]), "template_id": .null])]
        return String(decoding: try Share.seal(item: item, code: code, sender: "Desk PC", now: now), as: UTF8.self)
    }

    private func inbox(at offset: Int64 = 10) -> ShareInbox {
        ShareInbox(directory: dir.appendingPathComponent("in"), clock: TestClock(now + offset), ownedFolders: [])
    }

    func testDeliveringAgainKeepsTheCount() throws {
        let box = inbox()
        let text = try package()
        box.deliver(text: text)
        XCTAssertFalse(box.open(code: wrong))
        XCTAssertFalse(box.open(code: wrong))
        XCTAssertEqual(box.message, ShareText.wrongCode(left: 1))
        XCTAssertTrue(box.deliver(text: text))
        XCTAssertEqual(box.wrongCodes, 2)
        XCTAssertFalse(box.open(code: wrong))
        XCTAssertEqual(box.message, ShareText.threeWrong)
        XCTAssertNil(box.pending)
    }

    func testARelaunchKeepsTheCount() throws {
        let text = try package()
        let first = inbox()
        first.deliver(text: text)
        XCTAssertFalse(first.open(code: wrong))
        let relaunched = inbox(at: 20)
        relaunched.deliver(text: text)
        XCTAssertEqual(relaunched.wrongCodes, 1)
    }

    func testCountsOlderThanAPackageLifetimeAreDropped() throws {
        let text = try package()
        let first = inbox()
        first.deliver(text: text)
        XCTAssertFalse(first.open(code: wrong))
        let later = inbox(at: 10 + Share.lifetime + 1)
        later.deliver(text: text)
        XCTAssertEqual(later.wrongCodes, 0)
    }

    func testOpenOffMainOpensAndCounts() async throws {
        let box = inbox()
        box.deliver(text: try package())
        let refused = await box.openOffMain(code: wrong)
        XCTAssertFalse(refused)
        XCTAssertEqual(box.wrongCodes, 1)
        let opened = await box.openOffMain(code: code)
        XCTAssertTrue(opened, box.message ?? "")
        XCTAssertEqual(box.preview?.item["title"], .string("Shared note"))
    }

    func testARejectedPackageDropsTheOffMainResult() async throws {
        let box = inbox()
        box.deliver(text: try package())
        async let result = box.openOffMain(code: code)
        box.reject()
        let opened = await result
        XCTAssertFalse(opened)
        XCTAssertNil(box.preview)
    }
}
