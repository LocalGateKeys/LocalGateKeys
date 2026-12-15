import XCTest
import LGKCore
@testable import AppSharedMac

/// The Mac side of AI agents: what the gate may read from the vault, who the approval names, the settings keys.
@MainActor
final class MacAgentGateTests: XCTestCase {
    func testVaultForTheGateCarriesNoSecrets() throws {
        let login = try XCTUnwrap(VaultItem(id: "l1", record: [
            "kind": .string("web"), "title": .string("PayPal"), "username": .string("alice"),
            "password": .string("hunter2-pass"), "notes": .string("secret notes"), "favorite": .bool(true),
            "scope": .object(["ai_agents": .bool(true), "urls": .array([.object(["url": .string("https://www.paypal.com")])])]),
        ]))
        let passkey = try XCTUnwrap(VaultItem(id: "p1", record: [
            "kind": .string("passkey"), "title": .string("GitHub"),
            "payload": .object(["credential_id": .string("cred"), "relying_party_id": .string("github.com"),
                                "user_name": .string("octo"), "private_key": .string("KEY")]),
        ]))
        let vault = MacAgentVault(items: [login, passkey])
        XCTAssertEqual(vault.logins().map(\.id), ["l1"])
        XCTAssertEqual(Set(vault.logins()[0].record.keys), ["kind", "scope", "username", "favorite"])
        XCTAssertEqual(vault.passkeys(), [AgentPasskey(credentialID: "cred", rpID: "github.com", userName: "octo")])
        let dumped = String(describing: vault)
        for secret in ["hunter2-pass", "secret notes", "KEY"] { XCTAssertFalse(dumped.contains(secret), secret) }
    }

    func testHiddenLoginsAndPasskeysDoNotExistForAgents() throws {
        let login = try XCTUnwrap(VaultItem(id: "l1", record: [
            "kind": .string("web"), "title": .string("PayPal"), "username": .string("alice"),
            "scope": .object(["ai_agents": .bool(true), "urls": .array([.object(["url": .string("https://www.paypal.com")])])]),
        ]))
        let passkey = try XCTUnwrap(VaultItem(id: "p1", record: [
            "kind": .string("passkey"), "title": .string("GitHub"),
            "payload": .object(["credential_id": .string("cred"), "relying_party_id": .string("github.com"),
                                "user_name": .string("octo"), "private_key": .string("KEY")]),
        ]))
        let travelling = MacAgentVault(items: [login, passkey], hidden: ["l1", "p1"])
        XCTAssertTrue(travelling.logins().isEmpty)
        XCTAssertTrue(travelling.passkeys().isEmpty)
        XCTAssertEqual(MacAgentVault(items: [login, passkey], hidden: ["p1"]).logins().map(\.id), ["l1"])
    }

    func testApprovalNamesTheProgramThatStartedLgk() {
        XCTAssertEqual(AgentPeer(pid: 1, path: "/Applications/LocalGateKeys.app/Contents/MacOS/lgk",
                                 parentPath: "/usr/local/bin/claude", auditToken: nil).programName, "claude")
        XCTAssertEqual(AgentPeer(pid: 1, path: "/usr/bin/python3", parentPath: "/bin/zsh", auditToken: nil).programName, "python3")
        XCTAssertEqual(AgentPeer.unknown.programName, "")
        XCTAssertFalse(AgentPeerCheck.isSafariExtension(.unknown), "no audit token: refused")
    }

    func testSettingsAreOffByDefaultAndStayOnThisMac() {
        let suite = "lgk-agents-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        XCTAssertEqual(DeveloperSettings.agentSettings(defaults), AgentGate.Settings(agentsEnabled: false, requireHello: false))
        defaults.set(true, forKey: DeveloperSettings.aiAgentsKey)
        XCTAssertTrue(DeveloperSettings.agentSettings(defaults).agentsEnabled)
        XCTAssertTrue(DeveloperSettings.aiAgentsKey.hasPrefix("settings.mac.developer."))
        XCTAssertTrue(AgentSocketNames.addCommand.hasSuffix("/Contents/MacOS/lgk\" mcp"))
    }

    func testLockAndDisablingAgentsRevokeSafariOffers() {
        let suite = "lgk-agent-release-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let gate = MacAgentGate(defaults: defaults)

        // Control: with no lock and no setting change, the same kind of offer is taken.
        let controlOffer = gate.releases.issue(origin: "https://login.example.com", entryIDs: ["login"],
                                               sessionGeneration: 1, expectedRevision: gate.releases.currentRevision)
        XCTAssertNotNil(controlOffer)
        XCTAssertNotNil(gate.releases.take(token: controlOffer, entryID: "login", origin: "https://login.example.com",
                                           sessionGeneration: 1))

        let lockOffer = gate.releases.issue(origin: "https://login.example.com", entryIDs: ["login"],
                                            sessionGeneration: 1, expectedRevision: gate.releases.currentRevision)!
        gate.lockReset()
        XCTAssertNil(gate.releases.take(token: lockOffer, entryID: "login", origin: "https://login.example.com",
                                        sessionGeneration: 1))

        defaults.set(true, forKey: DeveloperSettings.aiAgentsKey)
        let settingOffer = gate.releases.issue(origin: "https://login.example.com", entryIDs: ["login"],
                                               sessionGeneration: 2, expectedRevision: gate.releases.currentRevision)!
        gate.setEnabled(false)
        XCTAssertNil(gate.releases.take(token: settingOffer, entryID: "login", origin: "https://login.example.com",
                                        sessionGeneration: 2))
    }

    func testAgentEventsPassTheActivityRules() {
        for event in ["agent.search", "agent.request", "agent.fill"] {
            XCTAssertNotNil(ActivityRecorder.Event(rawValue: event))
            XCTAssertNoThrow(try LocalData.safeEventType(event), event)
        }
        for result in ["ok", "denied", "locked", "not_found", "failed", "skipped", "open"] {
            XCTAssertNotNil(ActivityRecorder.Result(rawValue: result), result)
            XCTAssertTrue(LocalData.ActivityEvent.results.contains(result), result)
        }
    }
}
