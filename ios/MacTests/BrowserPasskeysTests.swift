import XCTest
import CryptoKit
import LGKCore
@testable import AppSharedMac

/// Passkeys through the browser broker (Windows `passkey_broker.py` create, get, confirm, discard and
/// `validate_passkey_context`, `browser_broker.py` `_passkey_hint_browser`).
@MainActor
final class BrowserPasskeysTests: XCTestCase {
    private var vault: FakeBrowserVault!
    private var prompt: FakeBrowserPrompt!
    private var now: TimeInterval = 1000
    private let context = BrokerTest.pageContext()
    private let challenge = base64URLNoPad([UInt8](repeating: 9, count: 32))

    override func setUp() async throws {
        vault = FakeBrowserVault()
        prompt = FakeBrowserPrompt()
    }

    private func broker() -> MacBrowserBroker {
        let b = MacBrowserBroker(vault: vault, ui: prompt, settings: { true }, version: "1", clock: { [unowned self] in now })
        b.passkeysEnabled = { true }
        return b
    }

    private func send(_ b: MacBrowserBroker, _ action: String, _ extra: [String: Any] = [:], origin: String = BrokerTest.origin,
                      context: String? = nil) async -> [String: Any] {
        var r: [String: Any] = ["passkey_protocol": Int64(1), "origin": origin,
                                "context": context ?? BrokerTest.pageContext(origin: origin)]
        r.merge(extra) { _, b in b }
        return await b.dispatch(BrokerTest.request(action, r), peer: BrokerTest.verified)
    }

    private func createOptions(rpID: String? = "example.com") -> [String: Any] {
        var rp: [String: Any] = ["name": "Example"]
        if let rpID { rp["id"] = rpID }
        return ["rp": rp, "user": ["id": base64URLNoPad(Array("user-1".utf8)), "name": "alice", "displayName": "Alice"],
                "challenge": challenge, "pubKeyCredParams": [["type": "public-key", "alg": Int64(-7)]],
                "authenticatorSelection": ["userVerification": "preferred"]]
    }

    private func create(_ b: MacBrowserBroker, _ extra: [String: Any] = [:], origin: String = BrokerTest.origin,
                        rpID: String? = "example.com") async -> [String: Any] {
        var r: [String: Any] = ["user_activation": true, "options": createOptions(rpID: rpID)]
        r.merge(extra) { _, b in b }
        return await send(b, "passkey_create_browser", r, origin: origin)
    }

    private static func bytes(_ value: Any?) -> Data { Data(decodeBase64URL(value as? String ?? "", maxBytes: 1 << 20) ?? []) }

    func testCreateThenGetVerifiesSignature() async throws {
        let b = broker()
        let created = await create(b)
        XCTAssertEqual(created["ok"] as? Bool, true, "\(created)")
        XCTAssertEqual(created["passkey_protocol"] as? Int, 1)
        let credential = try XCTUnwrap(created["credential"] as? [String: Any])
        XCTAssertEqual(credential["public_key_algorithm"] as? Int, -7)
        XCTAssertEqual(credential["transports"] as? [String], ["internal"])
        let clientData = try JSONSerialization.jsonObject(with: Self.bytes(credential["client_data_json"])) as? [String: Any]
        XCTAssertEqual(clientData?["type"] as? String, "webauthn.create")
        XCTAssertEqual(clientData?["origin"] as? String, BrokerTest.origin)
        XCTAssertEqual(clientData?["challenge"] as? String, challenge)
        XCTAssertFalse(Self.bytes(credential["attestation_object"]).isEmpty)
        XCTAssertEqual(prompt.verifications.count, 1)

        // Stored like the AutoFill extension stores it: one passkey item for the relying party.
        let item = try XCTUnwrap(vault.items.first { $0.kind == "passkey" })
        XCTAssertEqual(vault.commits.map(\.created), [true])
        let payload = item.record["payload"]?.objectValue ?? [:]
        XCTAssertEqual(payload["relying_party_id"]?.stringValue, "example.com")
        XCTAssertEqual(payload["credential_id"]?.stringValue, credential["credential_id"] as? String)
        let stored = try XCTUnwrap(PasskeyKey(pkcs8B64URL: payload["private_key"]?.stringValue ?? ""))
        let spki = try P256.Signing.PublicKey(derRepresentation: Self.bytes(credential["public_key_spki"]))
        XCTAssertEqual(spki.rawRepresentation, stored.publicKey.rawRepresentation)

        now += 20   // past the cooldown of nothing: the create succeeded
        let got = await send(b, "passkey_get_browser", ["options": ["rpId": "example.com", "challenge": challenge]])
        XCTAssertEqual(got["ok"] as? Bool, true, "\(got)")
        let assertion = try XCTUnwrap(got["credential"] as? [String: Any])
        XCTAssertEqual(assertion["credential_id"] as? String, credential["credential_id"] as? String)
        XCTAssertEqual(assertion["user_handle"] as? String, base64URLNoPad(Array("user-1".utf8)))
        let authData = Self.bytes(assertion["authenticator_data"])
        let clientJSON = Self.bytes(assertion["client_data_json"])
        XCTAssertEqual(String(data: clientJSON, encoding: .utf8),
                       "{\"type\":\"webauthn.get\",\"challenge\":\"\(challenge)\",\"origin\":\"https://example.com\",\"crossOrigin\":false}")
        let signature = try P256.Signing.ECDSASignature(derRepresentation: Self.bytes(assertion["signature"]))
        XCTAssertTrue(stored.publicKey.isValidSignature(signature, for: authData + Data(SHA256.hash(data: clientJSON))))
        XCTAssertEqual(prompt.passkeyPrompts.last?.accounts.map(\.entryID), [item.id])
    }

    /// Owner decision D17: a strict website login for the passkey's site makes the sign-in ask for the master password
    /// (the strict confirmation, never Touch ID); a strict login for another site changes nothing.
    func testStrictLoginForTheSameSiteMakesThePasskeyStrict() async throws {
        let b = broker()
        let created = await create(b)
        XCTAssertEqual(created["ok"] as? Bool, true, "\(created)")
        let strict: [String: JSONValue] = ["require_master_password": .bool(true)]
        vault.items.append(FakeBrowserVault.login("other-site", url: "https://example.org/login", policy: strict))
        now += 20
        let before = prompt.verifications.count
        let plain = await send(b, "passkey_get_browser", ["options": ["rpId": "example.com", "challenge": challenge]])
        XCTAssertEqual(plain["ok"] as? Bool, true, "\(plain)")
        XCTAssertTrue(prompt.confirms.isEmpty)
        XCTAssertEqual(prompt.verifications.count, before + 1, "the usual user verification")

        vault.items.append(FakeBrowserVault.login("same-site", url: "https://example.com/login", policy: strict))
        now += 20
        let got = await send(b, "passkey_get_browser", ["options": ["rpId": "example.com", "challenge": challenge]])
        XCTAssertEqual(got["ok"] as? Bool, true, "\(got)")
        XCTAssertEqual(prompt.confirms.map(\.requireMasterPassword), [true])
        XCTAssertEqual(prompt.verifications.count, before + 1, "no Touch ID for a strict passkey")

        prompt.confirmAnswer = false
        now += 20
        let refused = await send(b, "passkey_get_browser", ["options": ["rpId": "example.com", "challenge": challenge]])
        XCTAssertNotEqual(refused["ok"] as? Bool, true, "\(refused)")
        XCTAssertEqual(prompt.confirms.count, 2)
    }

    func testRpIdMustMatchOrigin() async {
        let b = broker()
        let sub = "https://login.example.com"
        for bad in ["evil.com", "com", "ample.com", "login.example.com.evil.com"] {
            let reply = await create(b, origin: sub, rpID: bad)
            XCTAssertEqual(reply["error"] as? String, "security_error", bad)
            let get = await send(b, "passkey_get_browser", ["options": ["rpId": bad, "challenge": challenge]], origin: sub)
            XCTAssertEqual(get["error"] as? String, "security_error", bad)
        }
        XCTAssertTrue(prompt.passkeyPrompts.isEmpty)
        // An IP-address page cannot use passkeys.
        let ip = await create(b, origin: "https://127.0.0.1", rpID: nil)
        XCTAssertEqual(ip["error"] as? String, "security_error")
        // The parent domain (not a public suffix) is fine.
        let ok = await create(b, origin: sub, rpID: "example.com")
        XCTAssertEqual(ok["ok"] as? Bool, true, "\(ok)")
    }

    func testCrossOriginIframeWithoutPermissionFallsBack() async throws {
        let b = broker()
        _ = await create(b)
        let top = "https://top.test"
        let framed = "[17,\"document-1\",\"https://example.com\",\"operation-1\",\"\(top)\"]"
        let options: [String: Any] = ["rpId": "example.com", "challenge": challenge]
        let denied = await send(b, "passkey_get_browser", ["options": options, "top_origin": top], context: framed)
        XCTAssertEqual(denied["error"] as? String, "fallback")
        XCTAssertEqual(prompt.passkeyPrompts.count, 1)   // only the create's
        // A top origin on a create, or a context that does not bind it, is refused.
        let createFramed = await send(b, "passkey_create_browser", ["user_activation": true, "options": createOptions(),
                                                                    "top_origin": top], context: framed)
        XCTAssertEqual(createFramed["error"] as? String, "invalid_request")
        let unbound = await send(b, "passkey_get_browser", ["options": options, "top_origin": top, "publickey_get_allowed": true])
        XCTAssertEqual(unbound["error"] as? String, "invalid_request")
        let fiveWithout = await send(b, "passkey_get_browser", ["options": options], context: framed)
        XCTAssertEqual(fiveWithout["error"] as? String, "invalid_request")
        // With the permission: signed, and clientDataJSON names the top site.
        let allowed = await send(b, "passkey_get_browser", ["options": options, "top_origin": top, "publickey_get_allowed": true],
                                 context: framed)
        XCTAssertEqual(allowed["ok"] as? Bool, true, "\(allowed)")
        let clientJSON = Self.bytes((allowed["credential"] as? [String: Any])?["client_data_json"])
        XCTAssertTrue(String(data: clientJSON, encoding: .utf8)?.hasSuffix(",\"crossOrigin\":true,\"topOrigin\":\"https://top.test\"}") == true)
    }

    func testDiscardRemovesUnconfirmedCreate() async {
        let b = broker()
        let created = await create(b, ["passkey_confirm": true])
        XCTAssertEqual(created["ok"] as? Bool, true)
        XCTAssertEqual(vault.items.filter { $0.kind == "passkey" }.count, 1)
        // Another page's context learns nothing and changes nothing.
        let other = await send(b, "passkey_discard_browser", context: BrokerTest.pageContext(document: "document-2"))
        XCTAssertEqual(other["error"] as? String, "not_found")
        let discard = await send(b, "passkey_discard_browser")
        XCTAssertEqual(discard["ok"] as? Bool, true)
        XCTAssertTrue(vault.items.filter { $0.kind == "passkey" }.isEmpty)
        XCTAssertEqual(vault.discards.count, 1, "logged as a delete")
        let again = await send(b, "passkey_discard_browser")
        XCTAssertEqual(again["error"] as? String, "not_found")

        // A confirmed create stays, and a later discard finds nothing.
        now += 20
        _ = await create(b, ["passkey_confirm": true])
        let confirm = await send(b, "passkey_confirm_browser")
        XCTAssertEqual(confirm["ok"] as? Bool, true)
        let late = await send(b, "passkey_discard_browser")
        XCTAssertEqual(late["error"] as? String, "not_found")
        XCTAssertEqual(vault.items.filter { $0.kind == "passkey" }.count, 1)
    }

    func testDiscardLeavesAnEditedPasskey() async {
        let b = broker()
        let created = await create(b, ["passkey_confirm": true])
        XCTAssertEqual(created["ok"] as? Bool, true)
        guard let index = vault.items.firstIndex(where: { $0.kind == "passkey" }) else { return XCTFail("no passkey") }
        var record = vault.items[index].record
        record["title"] = .string("Renamed")
        vault.items[index] = VaultItem(id: vault.items[index].id, record: record)!
        let discard = await send(b, "passkey_discard_browser")
        XCTAssertEqual(discard["error"] as? String, "not_changed")
        XCTAssertEqual(vault.items.filter { $0.kind == "passkey" }.count, 1)
        XCTAssertTrue(vault.discards.isEmpty)
    }

    func testHintLocked() async {
        vault.unlocked = false
        let b = broker()
        let reply = await b.dispatch(BrokerTest.request("passkey_hint_browser"), peer: BrokerTest.verified)
        XCTAssertEqual(reply["error"] as? String, "locked")
        // Locked: create and get fall back without any prompt or unlock window.
        let created = await create(b)
        XCTAssertEqual(created["error"] as? String, "fallback")
        XCTAssertEqual(prompt.unlockCalls, 0)
        XCTAssertTrue(prompt.passkeyPrompts.isEmpty)
        vault.unlocked = true
        b.siteFeatures = SiteFeatures(sites: ["example.com": ["passkey"]], matcher: URLMatcher(rules: nil))
        let open = await b.dispatch(BrokerTest.request("passkey_hint_browser"), peer: BrokerTest.verified)
        XCTAssertEqual(open["supported"] as? Bool, true)
        XCTAssertEqual(open["has_passkey"] as? Bool, false)
    }

    func testProtocolActivationCooldownAndItemLimit() async {
        let b = broker()
        let noVersion = await b.dispatch(BrokerTest.request("passkey_get_browser", ["context": context]), peer: BrokerTest.verified)
        XCTAssertEqual(noVersion["error"] as? String, "version_mismatch")
        let noActivation = await create(b, ["user_activation": Int64(1)])
        XCTAssertEqual(noActivation["error"] as? String, "fallback")
        // Cancel cools the origin down: the next request falls back with no prompt.
        prompt.passkeyAnswer = { _ in .cancel }
        let cancelled = await create(b)
        XCTAssertEqual(cancelled["error"] as? String, "user_cancelled")
        let cooling = await create(b)
        XCTAssertEqual(cooling["error"] as? String, "fallback")
        XCTAssertEqual(prompt.passkeyPrompts.count, 1)
        now += 11
        prompt.passkeyAnswer = { _ in .browser }
        let browser = await create(b)
        XCTAssertEqual(browser["error"] as? String, "fallback")
        // A full free vault: no prompt, no key.
        now += 11
        vault.items = (0..<ItemLimit.freeItems).map { FakeBrowserVault.login("l\($0)", url: "https://s\($0).test") }
        let full = await create(b)
        XCTAssertEqual(full["error"] as? String, "item_limit")
        XCTAssertTrue(vault.commits.isEmpty)
    }
}
