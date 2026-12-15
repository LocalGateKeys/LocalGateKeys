import Foundation
import CryptoKit
import LGKCore
import AppSharedMac

// Identity fills (Windows `browser_broker.py` `_begin_identity_browser`, `_approve_identity_browser`,
// `_release_identity_browser`, `_cancel_identity_browser`, and `identity_fill.py`): metadata first, the app's
// approval of the selected fields, then one release of exactly those fields to the approved page document.

/// One-use identity and card approvals (Windows `IdentityReleaseManager` / `CardReleaseManager`): bound to the kind,
/// item, revision, origin, page context, selected fields and unlock generation; 60 s; used up by any release attempt.
final class FillApprovalBook {
    static let ttl: TimeInterval = 60
    static let maxApprovals = 128

    private struct Approval {
        let kind: BrowserChoice.Kind
        let entryID: String
        let revision: Int
        let origin: String
        let context: String
        let fields: [String]
        let generation: Int
        /// SHA-256 of the approved values: a release fails if the item changed since the review.
        let digest: Data
        let until: TimeInterval
    }

    private let clock: () -> TimeInterval
    private var approvals: [(token: String, value: Approval)] = []

    init(clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) { self.clock = clock }

    static func digest(_ values: [String: String], fields: [String]) -> Data {
        var hash = SHA256()
        for field in fields {
            hash.update(data: Data(field.utf8)); hash.update(data: Data([0]))
            hash.update(data: Data((values[field] ?? "").utf8)); hash.update(data: Data([0]))
        }
        return Data(hash.finalize())
    }

    func issue(kind: BrowserChoice.Kind, entryID: String, revision: Int, origin: String, context: String,
               fields: [String], values: [String: String], generation: Int) -> String {
        let now = clock()
        approvals.removeAll { $0.value.until <= now }
        if approvals.count >= Self.maxApprovals { approvals.removeFirst() }
        let token = GestureBook.randomHex(32)
        approvals.append((token, Approval(kind: kind, entryID: entryID, revision: revision, origin: origin, context: context,
                                          fields: fields, generation: generation,
                                          digest: Self.digest(values, fields: fields), until: now + Self.ttl)))
        return token
    }

    /// Uses up `token` first, then throws `sessionChanged` unless it names exactly this target, and the values
    /// `resolve` returns now are the reviewed ones.
    func release(_ token: String, kind: BrowserChoice.Kind, entryID: String, revision: Int, origin: String, context: String,
                 fields: [String], generation: Int, resolve: () throws -> [String: String]) throws -> [String: String] {
        guard let index = approvals.firstIndex(where: { $0.token == token }) else { throw BrowserFailure.sessionChanged }
        let approval = approvals.remove(at: index).value
        guard approval.until > clock(), approval.generation == generation, approval.kind == kind,
              approval.entryID == entryID, approval.revision == revision, approval.origin == origin,
              approval.context == context, approval.fields == fields else { throw BrowserFailure.sessionChanged }
        let values: [String: String]
        do { values = try resolve() } catch { throw BrowserFailure.sessionChanged }
        guard Self.digest(values, fields: fields) == approval.digest else { throw BrowserFailure.sessionChanged }
        return values
    }

    func revoke(_ token: String) { approvals.removeAll { $0.token == token } }
}

extension MacBrowserBroker {
    /// `identity_fill.py` `IDENTITY_FIELDS`: the only identity fields a page may get.
    static let identityFields: Set<String> = [
        "name", "given_name", "middle_name", "family_name", "organization", "company", "job_title", "email", "phone",
        "address", "address_line1", "address_line2", "city", "state", "postal_code", "country", "website",
    ]
    static let identityMaxSelected = 16

    /// Windows `validate_identity_context`: `[tabId, documentId, origin, operationId]` from the extension's sender
    /// metadata, with `origin` the request's own. Anything else is `invalid_request`.
    static func validateFillContext(_ context: String, origin: String) throws {
        guard (16...8192).contains(context.unicodeScalars.count),
              let parsed = try? JSONSerialization.jsonObject(with: Data(context.utf8), options: [.fragmentsAllowed]),
              let array = parsed as? [Any], array.count == 4 else { throw BrowserFailure.invalidRequest }
        guard let tab = array[0] as? NSNumber, CFGetTypeID(tab) != CFBooleanGetTypeID(), !CFNumberIsFloatType(tab),
              tab.int64Value >= 0 else { throw BrowserFailure.invalidRequest }
        guard let document = array[1] as? String, (1...256).contains(document.unicodeScalars.count),
              !document.contains("\0") else { throw BrowserFailure.invalidRequest }
        guard let pageOrigin = array[2] as? String, pageOrigin == origin else { throw BrowserFailure.invalidRequest }
        guard let operation = array[3] as? String, (1...128).contains(operation.unicodeScalars.count),
              !operation.contains("\0") else { throw BrowserFailure.invalidRequest }
    }

    /// Windows `normalize_selected_fields` / `normalize_selected_card_fields`: 1...`limit` known, distinct names.
    static func selectedFields(_ raw: Any?, allowed: Set<String>, limit: Int) throws -> [String] {
        guard let list = raw as? [Any], (1...limit).contains(list.count) else { throw BrowserFailure.invalidRequest }
        var result: [String] = []
        for value in list {
            guard let field = value as? String, allowed.contains(field), !result.contains(field) else {
                throw BrowserFailure.invalidRequest
            }
            result.append(field)
        }
        return result
    }

    /// The record's `revision` (1 when the record has none).
    static func revision(_ item: VaultItem) -> Int {
        if case .int(let n)? = item.record["revision"] { return Int(n) }
        return 1
    }

    /// An int that is not a bool (Python `type(x) is int`).
    static func strictInt(_ value: Any?) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), !CFNumberIsFloatType(number)
        else { return nil }
        return number.intValue
    }

    /// Constant-time match of the page's `session_id` with this unlock's.
    func sessionMatches(_ supplied: Any?) -> Bool {
        guard let supplied = supplied as? String, !supplied.isEmpty else { return false }
        let a = Array(supplied.utf8), b = Array(sessionID.utf8)
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    func registerIdentities() {
        register("begin_identity_browser") { try await $0.beginIdentity($1, origin: $2, context: $3) }
        register("approve_identity_browser") { try await $0.approveIdentity($1, origin: $2, context: $3) }
        register("release_identity_browser") { try $0.releaseIdentity($1, origin: $2, context: $3) }
        register("cancel_identity_browser") { broker, request, _, _ in
            if let token = request["approval"] as? String { broker.fillApprovals.revoke(token) }
            return ["ok": true]
        }
    }

    /// The identity's fields a page may get (empty values included, as on Windows).
    static func identityValues(_ item: VaultItem) -> [String: String] {
        var values: [String: String] = [:]
        for (key, value) in item.record["payload"]?.objectValue ?? [:] where identityFields.contains(key) {
            if let text = value.stringValue { values[key] = text }
        }
        return values
    }

    /// Unlocks when needed; false when the vault stays locked.
    func ensureUnlocked() async -> Bool {
        if isUnlocked { return true }
        return await ui.unlock() && isUnlocked
    }

    func beginIdentity(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let items = snapshot.items.filter { $0.kind == "identity" && !snapshot.hidden.contains($0.id) }
            .sorted { a, b in
                if a.favorite != b.favorite { return a.favorite }
                let la = Casefold.fold(a.title), lb = Casefold.fold(b.title)
                if !Scalars.equal(la, lb) { return Scalars.less(la, lb) }
                return Scalars.less(a.id, b.id)
            }
        guard !items.isEmpty else { return ["ok": false, "error": "identity_not_found"] }
        guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
        let profile = vault.profile
        return [
            "ok": true, "identity_protocol": Self.identityProtocol, "origin": origin, "session_id": sessionID,
            "profile": ["name": profile.name, "color": profile.color],
            "choices": items.map { item -> [String: Any] in
                ["entry_id": item.id, "title": item.title, "favorite": item.favorite, "revision": Self.revision(item),
                 "fields": Self.identityValues(item).keys.sorted()]
            },
        ]
    }

    /// Windows `_identity_request`: the selection, checked against the live item and this unlock's session.
    private func identityRequest(_ request: [String: Any]) throws -> (item: VaultItem, fields: [String], values: [String: String]) {
        guard let entryID = request["entry_id"] as? String, let revision = Self.strictInt(request["revision"]) else {
            throw BrowserFailure.sessionChanged
        }
        let fields = try Self.selectedFields(request["fields"], allowed: Self.identityFields, limit: Self.identityMaxSelected)
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        if snapshot.hidden.contains(entryID) { throw BrowserFailure.sessionChanged }
        guard let item = snapshot.items.first(where: { $0.id == entryID }), item.kind == "identity",
              Self.revision(item) == revision else { throw BrowserFailure.invalidRequest }
        let values = Self.identityValues(item)
        guard Set(fields).isSubset(of: values.keys) else { throw BrowserFailure.sessionChanged }
        guard sessionMatches(request["session_id"]) else { throw BrowserFailure.sessionChanged }
        return (item, fields, values)
    }

    func approveIdentity(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let generation = vault.generation
        let (item, fields, values) = try identityRequest(request)
        // Values appear only in the app's own review, never in a reply before the release.
        let lines = fields.map { "\($0): " + (values[$0] ?? "").replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ") }.joined(separator: "\n")
        let profile = vault.profile
        let approved = await ui.approve(
            title: String(localized: "browser.fill.identityTitle", defaultValue: "Approve identity fill?"),
            message: String(localized: "browser.fill.identityMessage",
                            defaultValue: "Profile: \(profile.name)\nOrigin: \(origin)\n\nSelected fields:\n\(lines)\n\nOnly these fields will be released once to this page."))
        guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
        guard approved else { return ["ok": false, "error": "user_cancelled"] }
        let revision = Self.revision(item)
        let token = fillApprovals.issue(kind: .identity, entryID: item.id, revision: revision, origin: origin,
                                        context: context, fields: fields, values: values, generation: generation)
        return ["ok": true, "identity_protocol": Self.identityProtocol, "approval": token, "entry_id": item.id,
                "revision": revision, "fields": fields, "session_id": sessionID]
    }

    func releaseIdentity(_ request: [String: Any], origin: String, context: String) throws -> [String: Any] {
        guard let token = request["approval"] as? String, let entryID = request["entry_id"] as? String,
              let revision = Self.strictInt(request["revision"]) else { return ["ok": false, "error": "invalid_request"] }
        let fields: [String]
        do {
            fields = try Self.selectedFields(request["fields"], allowed: Self.identityFields, limit: Self.identityMaxSelected)
        } catch {
            fillApprovals.revoke(token)   // a malformed attempt still uses the approval up
            throw BrowserFailure.sessionChanged
        }
        let values = try fillApprovals.release(token, kind: .identity, entryID: entryID, revision: revision, origin: origin,
                                               context: context, fields: fields, generation: vault.generation) {
            guard isUnlocked, let snapshot = vault.snapshot(), !snapshot.hidden.contains(entryID),
                  let item = snapshot.items.first(where: { $0.id == entryID }), item.kind == "identity",
                  Self.revision(item) == revision else { throw BrowserFailure.sessionChanged }
            let all = Self.identityValues(item)
            guard Set(fields).isSubset(of: all.keys) else { throw BrowserFailure.sessionChanged }
            return all.filter { fields.contains($0.key) }
        }
        return ["ok": true, "identity_protocol": Self.identityProtocol, "entry_id": entryID, "revision": revision,
                "fields": fields, "values": values]
    }
}
