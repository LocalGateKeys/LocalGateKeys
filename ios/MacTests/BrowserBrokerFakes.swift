import Foundation
import LGKCore
@testable import AppSharedMac

/// An in-memory vault and prompt for the browser broker tests.
@MainActor
final class FakeBrowserVault: BrowserVault {
    var unlocked = true
    var loads = 0
    var isUnlocked: Bool { unlocked }
    var generation = 1
    var items: [VaultItem] = []
    var hidden: Set<String> = []
    var profile: (name: String, color: String) = ("Personal", "#28C7FA")

    func snapshot() -> (items: [VaultItem], hidden: Set<String>)? { loads += 1; return unlocked ? (items, hidden) : nil }

    var isPro = false
    var commits: [(id: String, created: Bool)] = []
    var commitError: Error?
    func storeSnapshot() -> StoreSnapshot? {
        guard unlocked else { return nil }
        var snapshot = StoreSnapshot()
        for item in items {
            snapshot.records[item.id] = Wrapper.make(ns: item.kind == "web" ? .entry : .item, record: .object(item.record))
        }
        return snapshot
    }
    func commit(_ snapshot: StoreSnapshot, changed: String, created: Bool) throws {
        if let commitError { throw commitError }
        items = VaultItem.items(from: snapshot).sorted { $0.id < $1.id }
        commits.append((changed, created))
    }
    var discards: [String] = []
    func commitDiscard(_ snapshot: StoreSnapshot, removed: String) throws {
        if let commitError { throw commitError }
        items = VaultItem.items(from: snapshot).sorted { $0.id < $1.id }
        discards.append(removed)
    }
    func pairID(origin: String, saved: String) -> String? { SafariSites.pairID(indexKey: pairKey, origin: origin, saved: saved) }
    var pairKey = [UInt8](repeating: 7, count: 32)
    func item(_ id: String) -> VaultItem? { items.first { $0.id == id } }

    static func login(_ id: String, url: String, title: String = "Site", username: String = "alice",
                      password: String = "pw-secret", policy: [String: JSONValue] = [:], favorite: Bool = false) -> VaultItem {
        // A record `Normalise` accepts (a save rewrites it): label, timestamps, the legacy origin and the URL row.
        var scope: [String: JSONValue] = ["urls": .array([.object(["url": .string(url)])])]
        if let origin = try? Origin.originOf(url) { scope["origin"] = .string(origin) }
        var record: [String: JSONValue] = ["id": .string(id), "kind": .string("web"), "label": .string(title),
                                           "username": .string(username), "password": .string(password),
                                           "favorite": .bool(favorite), "tags": .array([]), "created_at": .int(1),
                                           "updated_at": .int(1), "scope": .object(scope)]
        if !policy.isEmpty { record["policy"] = .object(policy) }
        return VaultItem(id: id, record: record)!
    }

    /// A typed item (identity, card) with `payload` and an optional `revision`.
    static func typed(_ id: String, kind: String, title: String, payload: [String: JSONValue], revision: Int64? = nil,
                      policy: [String: JSONValue] = [:], favorite: Bool = false) -> VaultItem {
        var record: [String: JSONValue] = ["id": .string(id), "kind": .string(kind), "title": .string(title),
                                           "favorite": .bool(favorite), "payload": .object(payload)]
        if let revision { record["revision"] = .int(revision) }
        if !policy.isEmpty { record["policy"] = .object(policy) }
        return VaultItem(id: id, record: record)!
    }
}

@MainActor
final class FakeBrowserPrompt: BrowserPrompting {
    var unlockResult = false
    var unlockCalls = 0
    var onUnlock: (() -> Void)?
    var pickAnswer: ((_ choices: [BrowserChoice]) -> BrowserChoice?) = { $0.first }
    var picks: [[BrowserChoice]] = []
    /// Suspends `pick` until resumed (busy tests).
    var hold: CheckedContinuation<Void, Never>?
    var holdPick = false

    func pick(_ choices: [BrowserChoice], origin: String, kind: BrowserChoice.Kind) async -> BrowserChoice? {
        picks.append(choices)
        if holdPick { await withCheckedContinuation { hold = $0 } }
        return pickAnswer(choices)
    }

    var confirmAnswer = true
    var confirms: [BrowserChoice] = []
    var onConfirm: (() -> Void)?
    func confirm(_ choice: BrowserChoice, origin: String) async -> Bool {
        confirms.append(choice)
        onConfirm?()
        return confirmAnswer
    }

    var saveAnswer = true
    var saveConfirms: [(title: String, message: String)] = []
    var onConfirmSave: (() -> Void)?
    func confirmSave(title: String, message: String) async -> Bool {
        saveConfirms.append((title, message))
        onConfirmSave?()
        return saveAnswer
    }

    var approveAnswer = true
    var approvals: [(title: String, message: String)] = []
    var onApprove: (() -> Void)?
    func approve(title: String, message: String) async -> Bool {
        approvals.append((title, message))
        onApprove?()
        return approveAnswer
    }

    /// nil: approve the first account (or the create).
    var passkeyAnswer: ((_ accounts: [BrowserChoice]) -> BrowserPasskeyAnswer)?
    var passkeyPrompts: [(title: String, message: String, accounts: [BrowserChoice])] = []
    func passkey(title: String, message: String, accounts: [BrowserChoice]) async -> BrowserPasskeyAnswer {
        passkeyPrompts.append((title, message, accounts))
        return passkeyAnswer?(accounts) ?? .approve(accounts.first?.entryID)
    }

    var verifyAnswer = true
    var verifications: [String] = []
    func verifyUser(reason: String) async -> Bool {
        verifications.append(reason)
        return verifyAnswer
    }

    func unlock() async -> Bool {
        unlockCalls += 1
        if holdPick { await withCheckedContinuation { hold = $0 } }
        onUnlock?()
        return unlockResult
    }

    /// Closing the prompt also releases a held one.
    var cancelCalls = 0
    func cancelPrompt() {
        cancelCalls += 1
        let held = hold
        hold = nil
        held?.resume()
    }
}

enum BrokerTest {
    static let origin = "https://example.com"
    static let context = "[1,0,\"doc-123456789\"]"
    /// The extension's page context: tab id, document id, origin, operation id.
    static func pageContext(tab: Int = 17, document: String = "document-1", origin: String = origin) -> String {
        "[\(tab),\"\(document)\",\"\(origin)\",\"operation-1\"]"
    }
    static let verified = BrowserPeer(isOwnHost: true, browser: .chrome, browserVerified: true)

    /// A socket handler that answers `ping` only.
    static func pingOnly(version: String, locked: @escaping @Sendable () -> Bool) -> MacBrowserSocket.Handler {
        { request, _ in
            guard request["action"] as? String == "ping" else { return ["ok": false, "error": "unsupported_action"] }
            return ["ok": true, "version": version, "locked": locked()]
        }
    }

    static func request(_ action: String, _ extra: [String: Any] = [:]) -> [String: Any] {
        var r: [String: Any] = ["action": action, "protocol": Int64(2), "origin": origin, "context": context]
        r.merge(extra) { _, b in b }
        return r
    }
}
