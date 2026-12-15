import XCTest
import LGKCore
@testable import AppSharedMac

/// Recently generated passwords over `browser.sock` (contract 2026-12-01, G6 and G7): `record_generated_browser`,
/// `generated_offer_browser` and `save_generated_browser`. Each reply is pinned whole, field by field, against the
/// Windows broker (`tests/test_generated_history_broker.py`). Values never appear in a reply.
@MainActor
final class BrowserGeneratedTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private var local: InMemoryLocalData!
    private var box: GeneratedHistoryBox!
    private var copies: [String] = []
    private var now: TimeInterval = 1000

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
        local = InMemoryLocalData()
        copies = []
        now = 1000
        box = GeneratedHistoryBox()
        let vault = vault!, local = local!
        box.attach(GeneratedHistoryBox.Host(
            load: { local.localData },
            commit: { data in try local.commitLocalData(data) },
            savedPasswords: {
                guard let snapshot = vault.storeSnapshot() else { return [] }
                return GeneratedHistory.savedPasswords(in: snapshot)
            }))
    }

    private func broker() -> MacBrowserBroker {
        let b = MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1", clock: { [unowned self] in now })
        let box = box!
        b.generatedHistory = { box }
        b.copyGenerated = { [unowned self] value in copies.append(value) }
        b.generatedClearSeconds = { 25 }
        return b
    }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:],
                      origin: String = BrokerTest.origin) async -> [String: Any] {
        var request = BrokerTest.request(action, extra)
        request["origin"] = origin
        request["context"] = BrokerTest.pageContext(origin: origin)
        return await b.dispatch(request, peer: BrokerTest.verified)
    }

    private func nonce(_ b: MacBrowserBroker) async -> String {
        await send(b, "begin_gesture_browser", ["user_gesture": true])["gesture_nonce"] as? String ?? ""
    }

    private func storedValues() -> [String] { local.localData?.generatedHistory.map(\.value) ?? [] }

    private func assertReply(_ reply: [String: Any], _ expected: [String: Any], file: StaticString = #filePath,
                             line: UInt = #line) {
        XCTAssertEqual(NSDictionary(dictionary: reply), NSDictionary(dictionary: expected), file: file, line: line)
    }

    private static let invalidRequest: [String: Any] = ["ok": false, "error": "invalid_request",
                                                        "message": "The operation could not be validated."]

    // MARK: - record_generated_browser

    func testRecordFillKeepsItWithTheOriginAndNeverCopies() async {
        let b = broker()
        let reply = await send(b, "record_generated_browser", ["value": "Gen-secret-1", "via": "fill", "clear": false])
        assertReply(reply, ["ok": true, "recorded": true, "clear_seconds": 25])
        XCTAssertEqual(storedValues(), ["Gen-secret-1"])
        XCTAssertEqual(local.localData?.generatedHistory.first?.origin, "https://example.com")
        XCTAssertNil(local.localData?.generatedHistory.first?.label)
        XCTAssertTrue(copies.isEmpty)
        XCTAssertFalse(String(describing: reply).contains("Gen-secret-1"))
    }

    func testRecordWithoutClearDefaultsToNoCopy() async {
        let reply = await send(broker(), "record_generated_browser", ["value": "Gen-secret-1b", "via": "copy"])
        assertReply(reply, ["ok": true, "recorded": true, "clear_seconds": 25])
        XCTAssertTrue(copies.isEmpty)
    }

    func testRecordCopyWithClearCopiesInTheApp() async {
        let reply = await send(broker(), "record_generated_browser", ["value": "Gen-secret-2", "via": "copy", "clear": true])
        assertReply(reply, ["ok": true, "recorded": true, "clear_seconds": 25])
        XCTAssertEqual(copies, ["Gen-secret-2"])
    }

    func testClearSecondsIsTheAppTimeout() async {
        let b = broker()
        b.generatedClearSeconds = { 300 }
        let reply = await send(b, "record_generated_browser", ["value": "Gen-secret-2b", "via": "copy", "clear": true])
        assertReply(reply, ["ok": true, "recorded": true, "clear_seconds": 300])
    }

    func testRecordFromAPopupWithoutOriginOrContext() async {
        let b = broker()
        let request: [String: Any] = ["action": "record_generated_browser", "protocol": Int64(2), "value": "Gen-secret-3",
                                      "via": "copy", "clear": true]
        let reply = await b.dispatch(request, peer: BrokerTest.verified)
        assertReply(reply, ["ok": true, "recorded": true, "clear_seconds": 25])
        XCTAssertEqual(copies, ["Gen-secret-3"])
        XCTAssertNil(local.localData?.generatedHistory.first?.origin)
    }

    func testRecordOriginAndContextMustComeTogether() async {
        let b = broker()
        // A context without an origin.
        var request: [String: Any] = ["action": "record_generated_browser", "protocol": Int64(2), "value": "x2",
                                      "via": "copy", "clear": false, "context": BrokerTest.pageContext()]
        assertReply(await b.dispatch(request, peer: BrokerTest.verified), Self.invalidRequest)
        // An origin without a context.
        request = ["action": "record_generated_browser", "protocol": Int64(2), "value": "x2", "via": "fill",
                   "origin": BrokerTest.origin]
        assertReply(await b.dispatch(request, peer: BrokerTest.verified), Self.invalidRequest)
        // An origin that is not one.
        request["origin"] = "not an origin"
        request["context"] = BrokerTest.pageContext()
        assertReply(await b.dispatch(request, peer: BrokerTest.verified), Self.invalidRequest)
        XCTAssertEqual(storedValues(), [])
    }

    func testRepeatedValueIsNotRecordedOrCopiedAgain() async {
        let b = broker()
        _ = await send(b, "record_generated_browser", ["value": "Gen-repeat", "via": "fill", "clear": false])
        let reply = await send(b, "record_generated_browser", ["value": "Gen-repeat", "via": "copy", "clear": true])
        assertReply(reply, ["ok": true, "recorded": false])
        XCTAssertTrue(copies.isEmpty, "the extension writes the clipboard itself when recorded is false")
        XCTAssertEqual(storedValues(), ["Gen-repeat"])
    }

    func testRecordOfASavedPasswordIsNotKeptOrCopied() async {
        vault.items = [FakeBrowserVault.login("a", url: "https://other.example", password: "already-saved")]
        let reply = await send(broker(), "record_generated_browser", ["value": "already-saved", "via": "copy", "clear": true])
        assertReply(reply, ["ok": true, "recorded": false])
        XCTAssertTrue(copies.isEmpty)
        XCTAssertEqual(storedValues(), [])
    }

    func testRecordRefusesBadValues() async {
        let b = broker()
        let cases: [[String: Any]] = [
            ["value": "", "via": "fill"], ["value": String(repeating: "a", count: 4097), "via": "fill"],
            ["value": "a\u{0}b", "via": "fill"], ["value": Int64(5), "via": "fill"], ["value": "ok", "via": "type"],
            ["value": "ok", "via": "copy", "clear": "yes"], ["value": "ok", "via": "copy", "clear": Int64(1)],
            ["value": "ok", "via": "copy", "clear": NSNull()],
        ]
        for fields in cases {
            assertReply(await send(b, "record_generated_browser", fields), ["ok": false, "error": "invalid"])
        }
        XCTAssertEqual(storedValues(), [])
        XCTAssertTrue(copies.isEmpty)
    }

    func testLockedSaysLockedAndCopiesNothing() async {
        let b = broker()
        vault.unlocked = false
        assertReply(await send(b, "record_generated_browser", ["value": "ok", "via": "copy", "clear": true]),
                    ["ok": false, "error": "locked"])
        assertReply(await send(b, "generated_offer_browser"), ["ok": false, "error": "locked"])
        XCTAssertTrue(copies.isEmpty, "nothing is copied while locked")
        XCTAssertEqual(storedValues(), [])
    }

    func testRecordNeedsNoGestureAndIsNotInteractive() {
        XCTAssertNil(MacBrowserBroker.gestureGates["record_generated_browser"])
        XCTAssertFalse(MacBrowserBroker.interactive.contains("record_generated_browser"))
        XCTAssertFalse(MacBrowserBroker.interactive.contains("generated_offer_browser"))
        XCTAssertEqual(MacBrowserBroker.gestureGates["save_generated_browser"], false)
        XCTAssertTrue(MacBrowserBroker.interactive.contains("save_generated_browser"))
    }

    func testRecordBudgetIsThirtyAMinuteForAllSites() async {
        let b = broker()
        // Each record a second later: the list keeps the 20 newest, and a tie at one second could drop the last one.
        var tick: Int64 = 1_800_000_000   // a fixed fake time, not the wall clock
        box.clock = { tick += 1; return tick }
        for index in 0..<GeneratedRecordBook.limit {
            let origin = index.isMultiple(of: 2) ? BrokerTest.origin : "https://other.example"
            let reply = await send(b, "record_generated_browser", ["value": "v-\(index)", "via": "fill"], origin: origin)
            XCTAssertEqual(reply["ok"] as? Bool, true)
        }
        let limited = await send(b, "record_generated_browser", ["value": "one-more", "via": "fill"],
                                 origin: "https://third.example")
        assertReply(limited, MacBrowserBroker.rateLimited)
        XCTAssertFalse(storedValues().contains("one-more"))
        now += GeneratedRecordBook.window
        let later = await send(b, "record_generated_browser", ["value": "one-more", "via": "fill"])
        XCTAssertEqual(later["recorded"] as? Bool, true)
    }

    func testIntegrationOffAndOldProtocol() async {
        let off = MacBrowserBroker(vault: vault, ui: prompt, settings: { false }, version: "1", clock: { 0 })
        let reply = await off.dispatch(BrokerTest.request("record_generated_browser", ["value": "v", "via": "fill"]),
                                       peer: BrokerTest.verified)
        XCTAssertEqual(reply["error"] as? String, "integration_disabled")
        var old = BrokerTest.request("record_generated_browser", ["value": "v", "via": "fill"])
        old["protocol"] = Int64(1)
        let mismatch = await broker().dispatch(old, peer: BrokerTest.verified)
        XCTAssertEqual(mismatch["error"] as? String, "version_mismatch")
        let unknown = await send(broker(), "record_generated_browser_v9", ["value": "v"])
        assertReply(unknown, ["ok": false, "error": "unsupported_action"])
    }

    // MARK: - generated_offer_browser

    func testOfferForThisOriginOnlyWithoutSavedLogin() async {
        let b = broker()
        _ = await send(b, "record_generated_browser", ["value": "Gen-offer", "via": "fill"])
        let id = local.localData?.generatedHistory.first?.id
        var reply = await send(b, "generated_offer_browser")
        assertReply(reply, ["ok": true, "offer": true, "entry_id": id ?? ""])
        XCTAssertFalse(String(describing: reply).contains("Gen-offer"))
        reply = await send(b, "generated_offer_browser", origin: "https://other.example")
        assertReply(reply, ["ok": true, "offer": false])
        // A travel-hidden login for the site also stops the offer (and is never revealed).
        vault.items = [FakeBrowserVault.login("h", url: "https://example.com", password: "something-else")]
        vault.hidden = ["h"]
        reply = await send(b, "generated_offer_browser")
        assertReply(reply, ["ok": true, "offer": false])
    }

    func testOfferIgnoresEntriesOlderThanADay() async {
        let b = broker()
        // One fake time for the history box and the broker's offer check, so nothing reads the wall clock.
        let fakeNow: Int64 = 1_800_000_000
        b.now = { Date(timeIntervalSince1970: TimeInterval(fakeNow)) }
        box.clock = { fakeNow - 86_401 }
        _ = await send(b, "record_generated_browser", ["value": "Gen-old", "via": "fill"])
        box.clock = { fakeNow }
        XCTAssertEqual(storedValues(), ["Gen-old"])
        assertReply(await send(b, "generated_offer_browser"), ["ok": true, "offer": false])
    }

    func testOfferSharesThePerSiteProbeBudget() async {
        let b = broker()
        for _ in 0..<ProbeBook.perOrigin {
            let reply = await send(b, "generated_offer_browser")
            XCTAssertEqual(reply["ok"] as? Bool, true)
        }
        assertReply(await send(b, "generated_offer_browser"), MacBrowserBroker.rateLimited)
        now += ProbeBook.window
        assertReply(await send(b, "generated_offer_browser"), ["ok": true, "offer": false])
    }

    // MARK: - save_generated_browser

    func testSaveGeneratedNeedsAGestureThenSavesAndForgetsTheEntry() async throws {
        let b = broker()
        _ = await send(b, "record_generated_browser", ["value": "Gen-save", "via": "fill"])
        let id = try XCTUnwrap(local.localData?.generatedHistory.first?.id)
        // No nonce and no gesture at all: refused as on Windows (`_GESTURE_GATES` "gesture", not grant-bound).
        var reply = await send(b, "save_generated_browser", ["entry_id": id])
        XCTAssertEqual(reply["error"] as? String, "user_gesture_required")
        XCTAssertTrue(vault.commits.isEmpty)
        reply = await send(b, "save_generated_browser", ["entry_id": id, "username": "alice", "gesture_nonce": await nonce(b)])
        assertReply(reply, ["ok": true, "status": "created"])
        XCTAssertEqual(prompt.saveConfirms.count, 1)
        XCTAssertEqual(vault.items.first?.record["password"]?.stringValue, "Gen-save")
        XCTAssertEqual(storedValues(), [], "the saved login has it now")
    }

    func testSaveGeneratedRefusesAnotherSitesEntryBadIdsAndUnknownIds() async throws {
        let b = broker()
        _ = await send(b, "record_generated_browser", ["value": "Gen-elsewhere", "via": "fill"], origin: "https://other.example")
        let id = try XCTUnwrap(local.localData?.generatedHistory.first?.id)
        assertReply(await send(b, "save_generated_browser", ["entry_id": id, "gesture_nonce": await nonce(b)]),
                    ["ok": false, "error": "entry_not_for_site"])
        assertReply(await send(b, "save_generated_browser", ["entry_id": "XYZ", "gesture_nonce": await nonce(b)]),
                    ["ok": false, "error": "invalid_entry_id"])
        assertReply(await send(b, "save_generated_browser", ["entry_id": "0123456789abcdef", "gesture_nonce": await nonce(b)]),
                    ["ok": false, "error": "not_found"])
        XCTAssertTrue(vault.commits.isEmpty)
        XCTAssertTrue(prompt.saveConfirms.isEmpty)
    }

    func testSaveGeneratedRefusesAnEntryWithoutAnOrigin() async throws {
        let b = broker()
        let request: [String: Any] = ["action": "record_generated_browser", "protocol": Int64(2), "value": "Gen-no-site",
                                      "via": "copy", "clear": false]
        _ = await b.dispatch(request, peer: BrokerTest.verified)
        let id = try XCTUnwrap(local.localData?.generatedHistory.first?.id)
        assertReply(await send(b, "save_generated_browser", ["entry_id": id, "gesture_nonce": await nonce(b)]),
                    ["ok": false, "error": "entry_not_for_site"])
    }

    func testSaveGeneratedUsernameMustBeText() async throws {
        let b = broker()
        _ = await send(b, "record_generated_browser", ["value": "Gen-user", "via": "fill"])
        let id = try XCTUnwrap(local.localData?.generatedHistory.first?.id)
        assertReply(await send(b, "save_generated_browser", ["entry_id": id, "username": NSNull(),
                                                             "gesture_nonce": await nonce(b)]), Self.invalidRequest)
        XCTAssertTrue(vault.commits.isEmpty)
    }
}
