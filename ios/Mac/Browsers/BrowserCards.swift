import Foundation
import LGKCore
import AppSharedMac

// Card fills (Windows `browser_broker.py` `_begin_card_browser`, `_approve_card_browser`, `_release_card_browser`,
// `_cancel_card_browser`, and `identity_fill.py` card helpers): the identity flow with autocomplete tokens. The number
// and CVV leave the app only after the app's approval; a strict card's CVV also needs the master password. The PIN is
// never released.
extension MacBrowserBroker {
    /// `CARD_FILL_TOKENS`, in order.
    static let cardTokens = ["cc-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "cc-type"]
    static let cardLabels: [String: String] = [
        "cc-name": "Cardholder name", "cc-number": "Card number", "cc-exp": "Expiry (MM/YYYY)",
        "cc-exp-month": "Expiry month", "cc-exp-year": "Expiry year", "cc-csc": "Security code (CVV)", "cc-type": "Card brand",
    ]
    static let cardProtected: Set<String> = ["cc-number", "cc-csc"]

    func registerCards() {
        register("begin_card_browser") { try await $0.beginCard($1, origin: $2, context: $3) }
        register("approve_card_browser") { try await $0.approveCard($1, origin: $2, context: $3) }
        register("release_card_browser") { try $0.releaseCard($1, origin: $2, context: $3) }
        register("cancel_card_browser") { broker, request, _, _ in
            if let token = request["approval"] as? String { broker.fillApprovals.revoke(token) }
            return ["ok": true]
        }
    }

    /// Windows `card_fill_view`: every token, empty when the card lacks it; never the PIN.
    static func cardValues(_ item: VaultItem) -> [String: String] {
        let payload = item.record["payload"]?.objectValue ?? [:]
        func text(_ key: String) -> String { payload[key]?.stringValue ?? "" }
        // `card_expiry_parts`: "MM/YY" → ("MM", "20YY").
        var month = "", year = ""
        let expiry = text("expiry")
        if let slash = expiry.firstIndex(of: "/") {
            month = String(expiry[..<slash])
            year = String(expiry[expiry.index(after: slash)...])
            if year.count == 2 { year = "20" + year }
        }
        return ["cc-name": text("cardholder"), "cc-number": text("number"),
                "cc-exp": !month.isEmpty && !year.isEmpty ? "\(month)/\(year)" : "", "cc-exp-month": month,
                "cc-exp-year": year, "cc-csc": text("cvv"), "cc-type": text("brand")]
    }

    func beginCard(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let items = snapshot.items.filter { $0.kind == "card" && !snapshot.hidden.contains($0.id) }
            .sorted { a, b in
                if a.favorite != b.favorite { return a.favorite }
                let la = Casefold.fold(a.title), lb = Casefold.fold(b.title)
                if !Scalars.equal(la, lb) { return Scalars.less(la, lb) }
                return Scalars.less(a.id, b.id)
            }
        guard !items.isEmpty else { return ["ok": false, "error": "card_not_found"] }
        guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
        let profile = vault.profile
        var reply: [String: Any] = [
            "ok": true, "card_protocol": Self.cardProtocol, "origin": origin, "session_id": sessionID,
            "profile": ["name": profile.name, "color": profile.color],
            "choices": items.map { item -> [String: Any] in
                let payload = item.record["payload"]?.objectValue ?? [:]
                let values = Self.cardValues(item)
                var metadata: [String: Any] = [:]
                for token in Self.cardTokens {
                    metadata[token] = ["label": Self.cardLabels[token] ?? token, "protected": Self.cardProtected.contains(token),
                                       "present": !(values[token] ?? "").isEmpty]
                }
                return ["entry_id": item.id, "title": item.title, "favorite": item.favorite, "revision": Self.revision(item),
                        "brand": payload["brand"]?.stringValue ?? "", "last4": payload["last4"]?.stringValue ?? "",
                        "fields": metadata]
            },
        ]
        reply.merge(gestures.fields(origin: origin, context: context)) { a, _ in a }
        return reply
    }

    /// Windows `_card_request`.
    private func cardRequest(_ request: [String: Any]) throws -> (item: VaultItem, fields: [String], values: [String: String]) {
        guard let entryID = request["entry_id"] as? String, let revision = Self.strictInt(request["revision"]) else {
            throw BrowserFailure.sessionChanged
        }
        let fields = try Self.selectedFields(request["fields"], allowed: Set(Self.cardTokens), limit: Self.cardTokens.count)
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        if snapshot.hidden.contains(entryID) { throw BrowserFailure.sessionChanged }
        guard let item = snapshot.items.first(where: { $0.id == entryID }), item.kind == "card",
              Self.revision(item) == revision else { throw BrowserFailure.invalidRequest }
        let values = Self.cardValues(item)
        guard fields.allSatisfy({ !(values[$0] ?? "").isEmpty }) else { throw BrowserFailure.sessionChanged }
        guard sessionMatches(request["session_id"]) else { throw BrowserFailure.sessionChanged }
        return (item, fields, values)
    }

    /// One review line; the number shows its last four only and the CVV is masked.
    static func cardReviewLine(_ field: String, _ raw: String) -> String {
        var value = raw.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ")
        if field == "cc-number" {
            value = value.count >= 4 ? "•••• " + String(value.suffix(4)) : "••••"
        } else if cardProtected.contains(field) {
            value = String(repeating: "•", count: max(3, min(value.count, 4)))
        }
        return "\(cardLabels[field] ?? field): \(value)"
    }

    func approveCard(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let generation = vault.generation
        let (item, fields, values) = try cardRequest(request)
        let lines = fields.map { Self.cardReviewLine($0, values[$0] ?? "") }.joined(separator: "\n")
        let profile = vault.profile
        let approved = await ui.approve(
            title: String(localized: "browser.fill.cardTitle", defaultValue: "Approve card fill?"),
            message: String(localized: "browser.fill.cardMessage",
                            defaultValue: "Profile: \(profile.name)\nOrigin: \(origin)\nCard: \(item.title)\n\nSelected fields:\n\(lines)\n\nOnly these fields will be released once to this page. The PIN is never released."))
        guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
        guard approved else { return ["ok": false, "error": "user_cancelled"] }
        if fields.contains("cc-csc"), MacAccess.requiresMasterPassword(item.record) {
            // A strict card's CVV: the master password (or Touch ID) as well.
            let choice = BrowserChoice(kind: .card, entryID: item.id, label: item.title, requireMasterPassword: true,
                                       detail: item.cardSummary)
            guard await ui.confirm(choice, origin: origin) else { return ["ok": false, "error": "user_cancelled"] }
            guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
        }
        let revision = Self.revision(item)
        let token = fillApprovals.issue(kind: .card, entryID: item.id, revision: revision, origin: origin, context: context,
                                        fields: fields, values: values, generation: generation)
        var reply: [String: Any] = ["ok": true, "card_protocol": Self.cardProtocol, "approval": token, "entry_id": item.id,
                                    "revision": revision, "fields": fields, "session_id": sessionID]
        reply.merge(gestures.fields(origin: origin, context: context)) { a, _ in a }
        return reply
    }

    /// The gesture nonce from the approval is checked by `dispatch` (`gestureGates`).
    func releaseCard(_ request: [String: Any], origin: String, context: String) throws -> [String: Any] {
        guard let token = request["approval"] as? String, let entryID = request["entry_id"] as? String,
              let revision = Self.strictInt(request["revision"]) else { return ["ok": false, "error": "invalid_request"] }
        let fields: [String]
        do {
            fields = try Self.selectedFields(request["fields"], allowed: Set(Self.cardTokens), limit: Self.cardTokens.count)
        } catch {
            fillApprovals.revoke(token)
            throw BrowserFailure.sessionChanged
        }
        let values = try fillApprovals.release(token, kind: .card, entryID: entryID, revision: revision, origin: origin,
                                               context: context, fields: fields, generation: vault.generation) {
            guard isUnlocked, let snapshot = vault.snapshot(), !snapshot.hidden.contains(entryID),
                  let item = snapshot.items.first(where: { $0.id == entryID }), item.kind == "card",
                  Self.revision(item) == revision else { throw BrowserFailure.sessionChanged }
            let all = Self.cardValues(item)
            guard fields.allSatisfy({ !(all[$0] ?? "").isEmpty }) else { throw BrowserFailure.sessionChanged }
            return all.filter { fields.contains($0.key) }
        }
        return ["ok": true, "card_protocol": Self.cardProtocol, "entry_id": entryID, "revision": revision,
                "fields": fields, "values": values]
    }
}
