import Foundation
import LGKCore
import AppSharedMac

// Recently generated passwords for Chrome, Edge and Firefox (contract 2026-12-01, G6 and G7; Windows
// `browser_broker.py` `_record_generated_browser`, `_generated_offer_browser`, `_save_generated_browser`): the
// extension hands the app a password it generated, asks whether to offer saving the one generated on this page, and
// saves it. The replies match the Windows broker field by field. Values never appear in a reply; nothing here is logged.

/// The bound on `record_generated_browser` (Windows `_generated_record_allowed`): a page script can reach the
/// extension's worker, so at most `limit` records in a `window` second window, for all sites together.
final class GeneratedRecordBook {
    static let window: TimeInterval = 60
    static let limit = 30

    private let clock: () -> TimeInterval
    private var log: [TimeInterval] = []

    init(clock: @escaping () -> TimeInterval) { self.clock = clock }

    /// Counts the request when it is within the budget.
    func allowed() -> Bool {
        let now = clock()
        log.removeAll { now - $0 >= Self.window }
        if log.count >= Self.limit { return false }
        log.append(now)
        return true
    }
}

extension MacBrowserBroker {
    func registerGenerated() {
        register("generated_offer_browser") { broker, _, origin, _ in broker.generatedOffer(origin: origin) }
        register("save_generated_browser") { broker, request, origin, _ in try await broker.saveGenerated(request, origin: origin) }
    }

    static let invalidRequestReply: [String: Any] = ["ok": false, "error": "invalid_request",
                                                     "message": "The operation could not be validated."]

    /// `record_generated_browser` as `dispatch` receives it (after the protocol and settings checks). A popup copy on
    /// a tab that is not a web page has no origin and must then carry no context; any other request has a valid
    /// origin and page context, like every other action (Windows `dispatch_remote`). Anything else is
    /// `invalid_request`.
    func recordGeneratedRequest(_ request: [String: Any]) -> [String: Any] {
        var sent: Any? = request["origin"]
        if sent is NSNull { sent = nil }
        guard let rawOrigin = sent else {
            if let context = request["context"], !(context is NSNull) { return Self.invalidRequestReply }
            return recordGenerated(request, origin: nil)
        }
        guard let text = rawOrigin as? String, let origin = try? Origin.canonicalize(text),
              let context = request["context"] as? String, (16...8192).contains(context.unicodeScalars.count) else {
            return Self.invalidRequestReply
        }
        return recordGenerated(request, origin: origin)
    }

    /// `record_generated_browser` `{value, via: "fill" | "copy", clear}`: no prompt, never busy, no gesture.
    /// Replies, in this order (Windows `_record_generated_browser`):
    /// - `{"ok": false, "error": "invalid"}`: value not 1..4096 UTF-16 units or holding a NUL, `via` not fill or
    ///   copy, `clear` present but not a boolean (JSON null included);
    /// - `{"ok": false, "error": "locked"}`;
    /// - `rate_limited` (the probe reply) past `GeneratedRecordBook.limit` records a minute;
    /// - `{"ok": true, "recorded": false}`: the value is already in the list (a repeat), a saved login already has
    ///   it, or it could not be written. Nothing is copied: the extension then writes the clipboard itself;
    /// - `{"ok": true, "recorded": true, "clear_seconds": n}`: kept. `n` is the app's clipboard timeout. With `clear`
    ///   the app has copied the value itself (contract G6: "If `clear` was true, the app has copied the value"); the
    ///   pasteboard is cleared after `n` seconds only if it still holds this copy.
    func recordGenerated(_ request: [String: Any], origin: String?) -> [String: Any] {
        let invalid: [String: Any] = ["ok": false, "error": "invalid"]
        guard let value = request["value"] as? String, GeneratedHistory.isValidValue(value) else { return invalid }
        guard let via = request["via"] as? String, via == "fill" || via == "copy" else { return invalid }
        var clear = false
        if let raw = request["clear"] {
            guard let flag = Self.jsonBool(raw) else { return invalid }
            clear = flag
        }
        guard isUnlocked, let history = generatedHistory() else { return ["ok": false, "error": "locked"] }
        guard generatedRecords.allowed() else { return Self.rateLimited }
        history.reload()
        if history.entries.contains(where: { Self.sameBytes($0.value, value) }) {
            return ["ok": true, "recorded": false]
        }
        guard history.record(value, origin: origin) else { return ["ok": true, "recorded": false] }
        let seconds = generatedClearSeconds()
        if clear { copyGenerated(value) }
        return ["ok": true, "recorded": true, "clear_seconds": seconds]
    }

    /// A JSON boolean only: a number (1, 0) or null is not one, as with Python's `isinstance(value, bool)`.
    static func jsonBool(_ value: Any) -> Bool? {
        if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() { return nil }
        return value as? Bool
    }

    /// `generated_offer_browser`: offer to save the password generated here when the list has an entry for exactly
    /// this origin from the last 24 hours and no login (travel-hidden ones included, so a hidden login is never
    /// revealed) matches the origin. Shares the per-site probe budget of `site_logins_browser` (any top-frame script
    /// can ask). Never returns the value.
    func generatedOffer(origin: String) -> [String: Any] {
        guard isUnlocked, let history = generatedHistory() else { return ["ok": false, "error": "locked"] }
        guard probeAllowed(origin) else { return Self.rateLimited }
        guard let snapshot = vault.snapshot() else { return ["ok": false, "error": "locked"] }
        history.reload()
        let nowSeconds = Int64(now().timeIntervalSince1970)
        guard let entry = GeneratedHistory.offerEntry(history.entries, origin: origin, now: nowSeconds) else {
            return ["ok": true, "offer": false]
        }
        let saved = snapshot.items.contains { item in
            item.kind == "web" && matcher.matchRank(URLMatcher.entryURLs(item.record), candidate: origin) != nil
        }
        if saved { return ["ok": true, "offer": false] }
        return ["ok": true, "offer": true, "entry_id": entry.id]
    }

    /// `save_generated_browser` `{entry_id, username?}`: gesture-gated and confirmed in the app like `save_browser`
    /// (the same save path and replies). Errors, in order: `invalid_entry_id`, `invalid_request` (username not text,
    /// JSON null included), `user_cancelled` (not unlocked), `not_found` (no such entry now), `entry_not_for_site`
    /// (the entry was generated for another origin, or for none). Once saved, the login has the password and the
    /// entry leaves the list (G2).
    func saveGenerated(_ request: [String: Any], origin: String) async throws -> [String: Any] {
        guard let id = request["entry_id"] as? String, GeneratedHistory.isValidID(id) else {
            return ["ok": false, "error": "invalid_entry_id"]
        }
        let username = try Self.remoteText(request["username"] ?? "", limit: 512, allowEmpty: true)
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        guard let history = generatedHistory() else { return ["ok": false, "error": "locked"] }
        history.reload()
        guard let entry = history.entries.first(where: { $0.id == id }) else { return ["ok": false, "error": "not_found"] }
        guard let made = entry.origin, Self.sameBytes(made, origin) else {
            return ["ok": false, "error": "entry_not_for_site"]
        }
        let reply = try await saveLogin(origin: origin, username: username, password: entry.value, request: request)
        history.reload()
        return reply
    }
}
