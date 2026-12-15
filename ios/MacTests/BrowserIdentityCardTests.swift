import XCTest
import LGKCore
@testable import AppSharedMac

/// Identity and card fills through the browser broker (Windows `_begin/_approve/_release/_cancel_identity_browser`,
/// the card versions, and `validate_identity_context`).
@MainActor
final class BrowserIdentityCardTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private let context = BrokerTest.pageContext()

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
        vault.items = [
            FakeBrowserVault.typed("id1", kind: "identity", title: "Home", payload: [
                "given_name": .string("Alex"), "family_name": .string("Example"), "email": .string("alex@example.com"),
                "phone": .string("555-0100")], revision: 3),
            FakeBrowserVault.typed("card1", kind: "card", title: "Visa", payload: [
                "cardholder": .string("Alex Example"), "number": .string("4000000000026411"), "brand": .string("visa"),
                "last4": .string("6411"), "expiry": .string("08/29"), "cvv": .string("123"), "pin": .string("9876")],
                revision: 2),
        ]
    }

    private func broker() -> MacBrowserBroker { MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1") }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:],
                      context: String? = nil) async -> [String: Any] {
        var family: [String: Any] = action.hasSuffix("_card_browser") ? ["card_protocol": Int64(1)]
            : action.hasSuffix("_identity_browser") ? ["identity_protocol": Int64(1)] : [:]
        family["context"] = context ?? self.context
        family.merge(extra) { _, b in b }
        return await b.dispatch(BrokerTest.request(action, family), peer: BrokerTest.verified)
    }

    // MARK: context

    func testMalformedOrMismatchedContextIsRejected() async {
        let b = broker()
        let bad = [BrokerTest.context,                                                     // three elements
                   BrokerTest.pageContext(origin: "https://evil.com"),                     // other origin
                   "[-1,\"document-1\",\"https://example.com\",\"operation-1\"]",          // negative tab
                   "[true,\"document-1\",\"https://example.com\",\"operation-1\"]",        // bool tab
                   "[1.5,\"document-1\",\"https://example.com\",\"operation-1\"]",         // float tab
                   "[1,\"\",\"https://example.com\",\"operation-1\"]",                     // empty document
                   "[1,\"document-1\",\"https://example.com\",\"\"]",                      // empty operation
                   "{\"tab\":1,\"document\":\"document-1-xxxxx\"}",                        // not an array
                   "[1,\"document-1\",\"https://example.com\",\"op\",\"https://example.com\"]"]  // five elements
        for value in bad {
            let identity = await send(b, "begin_identity_browser", ["user_gesture": true], context: value)
            XCTAssertEqual(identity["error"] as? String, "invalid_request", value)
            let card = await send(b, "begin_card_browser", ["user_gesture": true], context: value)
            XCTAssertEqual(card["error"] as? String, "invalid_request", value)
        }
        // The timeout cancel carries no structured context and releases nothing.
        let cancel = await send(b, "cancel_card_browser", ["approval": "x"], context: BrokerTest.context)
        XCTAssertEqual(cancel["ok"] as? Bool, true)
        let good = await send(b, "begin_identity_browser", ["user_gesture": true])
        XCTAssertEqual(good["ok"] as? Bool, true)
    }

    // MARK: identities

    private func approveIdentity(_ b: MacBrowserBroker, fields: [String]) async -> [String: Any] {
        let begin = await send(b, "begin_identity_browser", ["user_gesture": true])
        return await send(b, "approve_identity_browser", ["user_gesture": true, "entry_id": "id1", "revision": 3,
                                                          "fields": fields, "session_id": begin["session_id"] ?? ""])
    }

    func testIdentityBeginIsMetadataOnly() async {
        let reply = await send(broker(), "begin_identity_browser", ["user_gesture": true])
        XCTAssertEqual(reply["identity_protocol"] as? Int, 1)
        let choice = (reply["choices"] as? [[String: Any]])?.first ?? [:]
        XCTAssertEqual(choice["fields"] as? [String], ["email", "family_name", "given_name", "phone"])
        XCTAssertEqual(choice["revision"] as? Int, 3)
        XCTAssertFalse(String(describing: reply).contains("Alex"))
    }

    func testIdentityFieldsSubset() async {
        let b = broker()
        let approval = await approveIdentity(b, fields: ["given_name", "email"])
        XCTAssertEqual(approval["ok"] as? Bool, true)
        XCTAssertNil(approval["values"])
        XCTAssertTrue(prompt.approvals.first?.message.contains("given_name: Alex") == true)
        XCTAssertFalse(prompt.approvals.first?.message.contains("555-0100") == true)
        let release = await send(b, "release_identity_browser", ["approval": approval["approval"] ?? "", "entry_id": "id1",
                                                                 "revision": 3, "fields": ["given_name", "email"]])
        XCTAssertEqual(release["values"] as? [String: String], ["given_name": "Alex", "email": "alex@example.com"])
        // Once only.
        let again = await send(b, "release_identity_browser", ["approval": approval["approval"] ?? "", "entry_id": "id1",
                                                               "revision": 3, "fields": ["given_name", "email"]])
        XCTAssertEqual(again["error"] as? String, "session_changed")
        // More fields than approved: refused, and the approval is used up.
        let other = await approveIdentity(b, fields: ["given_name"])
        let wider = await send(b, "release_identity_browser", ["approval": other["approval"] ?? "", "entry_id": "id1",
                                                               "revision": 3, "fields": ["given_name", "phone"]])
        XCTAssertEqual(wider["error"] as? String, "session_changed")
        let unknown = await approveIdentity(b, fields: ["password"])
        XCTAssertEqual(unknown["error"] as? String, "invalid_request")
    }

    func testIdentityRevisionChangeIsSessionChanged() async {
        let b = broker()
        let approval = await approveIdentity(b, fields: ["email"])
        vault.items[0] = FakeBrowserVault.typed("id1", kind: "identity", title: "Home",
                                                payload: ["email": .string("new@example.com")], revision: 4)
        let release = await send(b, "release_identity_browser", ["approval": approval["approval"] ?? "", "entry_id": "id1",
                                                                 "revision": 3, "fields": ["email"]])
        XCTAssertEqual(release["error"] as? String, "session_changed")
        // Same revision, changed value: refused too.
        vault.items[0] = FakeBrowserVault.typed("id1", kind: "identity", title: "Home",
                                                payload: ["email": .string("alex@example.com")], revision: 4)
        let next = await send(b, "approve_identity_browser", ["user_gesture": true, "entry_id": "id1", "revision": 4,
                                                              "fields": ["email"], "session_id": b.sessionID])
        vault.items[0] = FakeBrowserVault.typed("id1", kind: "identity", title: "Home",
                                                payload: ["email": .string("evil@example.com")], revision: 4)
        let changed = await send(b, "release_identity_browser", ["approval": next["approval"] ?? "", "entry_id": "id1",
                                                                 "revision": 4, "fields": ["email"]])
        XCTAssertEqual(changed["error"] as? String, "session_changed")
    }

    func testIdentityApprovalBoundToDocumentAndCancel() async {
        let b = broker()
        prompt.approveAnswer = false
        let declined = await approveIdentity(b, fields: ["email"])
        XCTAssertEqual(declined["error"] as? String, "user_cancelled")
        prompt.approveAnswer = true
        let approval = await approveIdentity(b, fields: ["email"])
        let elsewhere = await send(b, "release_identity_browser", ["approval": approval["approval"] ?? "", "entry_id": "id1",
                                                                   "revision": 3, "fields": ["email"]],
                                   context: BrokerTest.pageContext(document: "document-2"))
        XCTAssertEqual(elsewhere["error"] as? String, "session_changed")
        let cancelled = await approveIdentity(b, fields: ["email"])
        _ = await send(b, "cancel_identity_browser", ["approval": cancelled["approval"] ?? ""])
        let after = await send(b, "release_identity_browser", ["approval": cancelled["approval"] ?? "", "entry_id": "id1",
                                                               "revision": 3, "fields": ["email"]])
        XCTAssertEqual(after["error"] as? String, "session_changed")
        let stale = await send(b, "approve_identity_browser", ["user_gesture": true, "entry_id": "id1", "revision": 3,
                                                               "fields": ["email"], "session_id": "wrong"])
        XCTAssertEqual(stale["error"] as? String, "session_changed")
    }

    // MARK: cards

    private func approveCard(_ b: MacBrowserBroker, fields: [String]) async -> [String: Any] {
        let begin = await send(b, "begin_card_browser", ["user_gesture": true])
        return await send(b, "approve_card_browser", ["user_gesture": true, "entry_id": "card1", "revision": 2,
                                                      "fields": fields, "session_id": begin["session_id"] ?? ""])
    }

    func testCardBeginIsMetadataOnly() async {
        let reply = await send(broker(), "begin_card_browser", ["user_gesture": true])
        XCTAssertEqual(reply["card_protocol"] as? Int, 1)
        XCTAssertNotNil(reply["gesture_nonce"] as? String)
        let choice = (reply["choices"] as? [[String: Any]])?.first ?? [:]
        XCTAssertEqual(choice["last4"] as? String, "6411")
        XCTAssertEqual(choice["brand"] as? String, "visa")
        let number = (choice["fields"] as? [String: Any])?["cc-number"] as? [String: Any]
        XCTAssertEqual(number?["protected"] as? Bool, true)
        XCTAssertEqual(number?["present"] as? Bool, true)
        let text = String(describing: reply)
        XCTAssertFalse(text.contains("4000000000026411") || text.contains("123") || text.contains("9876"))
    }

    func testCardWrongProtocol() async {
        let b = broker()
        for protocolValue in [nil, Int64(2), true] as [Any?] {
            var request = BrokerTest.request("begin_card_browser", ["user_gesture": true, "context": context])
            request["card_protocol"] = protocolValue
            let reply = await b.dispatch(request, peer: BrokerTest.verified)
            XCTAssertEqual(reply["error"] as? String, "version_mismatch")
        }
    }

    func testCardReleaseNeedsGrant() async {
        let b = broker()
        let approval = await approveCard(b, fields: ["cc-number", "cc-exp", "cc-csc"])
        XCTAssertEqual(approval["ok"] as? Bool, true)
        XCTAssertFalse(prompt.approvals[0].message.contains("4000000000026411"))
        XCTAssertFalse(prompt.approvals[0].message.contains("123"))
        XCTAssertTrue(prompt.approvals[0].message.contains("•••• 6411"))
        let body: [String: Any] = ["approval": approval["approval"] ?? "", "entry_id": "card1", "revision": 2,
                                   "fields": ["cc-number", "cc-exp", "cc-csc"]]
        // No gesture nonce: refused before the approval is touched.
        let noNonce = await send(b, "release_card_browser", body)
        XCTAssertEqual(noNonce["error"] as? String, "gesture_nonce_required")
        // No approval: nothing.
        var forged = body
        forged["approval"] = "forged"
        forged["gesture_nonce"] = approval["gesture_nonce"] ?? ""
        let noGrant = await send(b, "release_card_browser", forged)
        XCTAssertEqual(noGrant["error"] as? String, "session_changed")
        let again = await approveCard(b, fields: ["cc-number", "cc-exp", "cc-csc"])
        var good = body
        good["approval"] = again["approval"] ?? ""
        good["gesture_nonce"] = again["gesture_nonce"] ?? ""
        let release = await send(b, "release_card_browser", good)
        XCTAssertEqual(release["values"] as? [String: String],
                       ["cc-number": "4000000000026411", "cc-exp": "08/2029", "cc-csc": "123"])
        XCTAssertTrue(prompt.confirms.isEmpty, "not strict: no master password")
    }

    func testStrictCardCvvNeedsMasterPassword() async {
        vault.items[1] = FakeBrowserVault.typed("card1", kind: "card", title: "Visa", payload: [
            "number": .string("4000000000026411"), "cvv": .string("123"), "expiry": .string("08/29")], revision: 2,
            policy: ["require_master_password": .bool(true)])
        let b = broker()
        let numberOnly = await approveCard(b, fields: ["cc-number"])
        XCTAssertEqual(numberOnly["ok"] as? Bool, true)
        XCTAssertTrue(prompt.confirms.isEmpty)
        prompt.confirmAnswer = false
        let cvv = await approveCard(b, fields: ["cc-csc"])
        XCTAssertEqual(cvv["error"] as? String, "user_cancelled")
        XCTAssertEqual(prompt.confirms.map(\.entryID), ["card1"])
        prompt.confirmAnswer = true
        let ok = await approveCard(b, fields: ["cc-csc"])
        XCTAssertNotNil(ok["approval"] as? String)
    }

    func testCardEmptyFieldOrPinRefused() async {
        let b = broker()
        let pin = await approveCard(b, fields: ["pin"])
        XCTAssertEqual(pin["error"] as? String, "invalid_request")
        vault.items[1] = FakeBrowserVault.typed("card1", kind: "card", title: "Visa", payload: [
            "number": .string("4000000000026411")], revision: 2)
        let empty = await approveCard(b, fields: ["cc-csc"])
        XCTAssertEqual(empty["error"] as? String, "session_changed")
    }
}
