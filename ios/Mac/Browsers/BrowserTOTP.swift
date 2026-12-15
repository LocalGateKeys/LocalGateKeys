import Foundation
import LGKCore
import AppSharedMac

// 2FA codes (Windows `browser_broker.py` `_begin_totp_browser`, `_release_totp_browser`): the page's picker gets
// exact-origin logins that have a 2FA key (metadata only); a grant then releases one code plus the next one, never
// the key.
extension MacBrowserBroker {
    func registerTOTP() {
        register("begin_totp_browser") { try await $0.beginTOTP($1, origin: $2, context: $3) }
        register("get_totp_browser") { try await $0.releaseTOTP($1, origin: $2, context: $3) }
    }

    /// The login has a 2FA key, plain or sealed (2FA lock): the picker lists it either way.
    static func hasTOTP(_ record: [String: JSONValue]) -> Bool { TOTPLock.hasTOTP(record["totp"]) }

    /// The login's 2FA settings, or nil without a key. A sealed key needs `keys`: nil (locked) throws
    /// `TOTPLockError.locked` (2FA lock).
    static func totpSpec(_ record: [String: JSONValue], keys: TOTPLockKeys? = nil) throws
        -> (secret: String, algorithm: String, digits: Int, period: Int)? {
        guard case .object(let t)? = record["totp"], let secret = try TOTPLock.secretOf(t, keys: keys), !secret.isEmpty else { return nil }
        func int(_ key: String, _ fallback: Int) -> Int { if case .int(let n)? = t[key] { return Int(n) }; return fallback }
        return (secret, t["algorithm"]?.stringValue ?? "SHA1", int("digits", 6), int("period", 30))
    }

    /// 2FA lock: the login's key is sealed and the codes are locked now.
    private func totpLocked(_ record: [String: JSONValue]) -> Bool {
        TOTPLock.isSealed(record["totp"]) && totpKeys() == nil
    }

    private static func legacyOrigin(_ item: VaultItem) -> String? { item.record["scope"]?.objectValue?["origin"]?.stringValue }

    func beginTOTP(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        if !isUnlocked {
            guard await ui.unlock(), isUnlocked else { return ["ok": false, "error": "user_cancelled"] }
        }
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let choices = snapshot.items.filter { item in
            item.kind == "web" && Self.legacyOrigin(item) == origin && !snapshot.hidden.contains(item.id)
                && Self.hasTOTP(item.record) && Self.fillPolicy(item.record) != "never"
        }.sorted { a, b in
            if a.favorite != b.favorite { return a.favorite }
            let la = Casefold.fold(a.title), lb = Casefold.fold(b.title)
            if !Scalars.equal(la, lb) { return Scalars.less(la, lb) }
            return Scalars.less(Casefold.fold(a.username), Casefold.fold(b.username))
        }
        guard !choices.isEmpty else { return ["ok": false, "error": "totp_not_found"] }
        guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
        let grant = grants.grant(kind: .totp, origin: origin, context: context, ids: choices.map(\.id), generation: generation)
        let profile = vault.profile
        var reply: [String: Any] = [
            "ok": true, "grant": grant, "origin": origin, "session_id": sessionID,
            "choices": choices.map { ["entry_id": $0.id, "username": $0.username, "label": $0.title, "favorite": $0.favorite] },
            "profile": ["name": profile.name, "color": profile.color],
        ]
        reply.merge(gestures.fields(origin: origin, context: context)) { a, _ in a }
        return reply
    }

    /// The 2FA login `entryID` if it is still a web login of this exact origin and not travel-hidden.
    private func liveTOTPLogin(_ entryID: String, origin: String) throws -> VaultItem {
        guard let snapshot = vault.snapshot(), let item = snapshot.items.first(where: { $0.id == entryID }),
              item.kind == "web", Self.legacyOrigin(item) == origin, !snapshot.hidden.contains(entryID) else {
            throw BrowserFailure.sessionChanged
        }
        return item
    }

    func releaseTOTP(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        try grants.permission(request["grant"], kind: .totp, origin: origin, context: context, entryID: request["entry_id"],
                              generation: vault.generation)
        guard let entryID = request["entry_id"] as? String else { throw BrowserFailure.sessionChanged }
        let generation = vault.generation
        var item = try liveTOTPLogin(entryID, origin: origin)
        guard Self.hasTOTP(item.record) else { return ["ok": false, "error": "totp_not_found"] }
        if Self.fillPolicy(item.record) == "never" { return ["ok": false, "error": "fill_disabled"] }
        // 2FA lock (spec 2026-12-02 §4): no code while the codes are locked; the grant is not consumed, so the page can
        // ask again once they are unlocked in the app.
        if totpLocked(item.record) { return ["ok": false, "error": "totp_locked"] }
        if MacAccess.requiresMasterPassword(item.record) {
            let choice = BrowserChoice(kind: .totp, entryID: item.id, label: item.title, username: item.username,
                                       favorite: item.favorite, requireMasterPassword: true)
            guard await ui.confirm(choice, origin: origin) else { return ["ok": false, "error": "user_cancelled"] }
            guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
        }
        if totpConfirm() {
            // Metadata only: never the key or a code.
            let profile = vault.profile
            let approved = await ui.approve(
                title: String(localized: "browser.fill.totpTitle", defaultValue: "Release 2FA code?"),
                message: String(localized: "browser.fill.totpMessage",
                                defaultValue: "Profile: \(profile.name)\nOrigin: \(origin)\nLogin: \(item.username)\n\nOne code will be typed into this page."))
            guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
            guard approved else { return ["ok": false, "error": "user_cancelled"] }
        }
        // The item as it is after any prompt.
        item = try liveTOTPLogin(entryID, origin: origin)
        if Self.fillPolicy(item.record) == "never" { throw BrowserFailure.sessionChanged }
        let found: (secret: String, algorithm: String, digits: Int, period: Int)?
        do { found = try Self.totpSpec(item.record, keys: totpKeys()) } catch TOTPLockError.locked {
            return ["ok": false, "error": "totp_locked"]   // locked during a prompt: the grant is still not consumed
        } catch {
            return ["ok": false, "error": "totp_not_found"]
        }
        guard let spec = found else { return ["ok": false, "error": "totp_not_found"] }
        let now = Int64(now().timeIntervalSince1970)
        let period = Int64(spec.period)
        let code: String, next: String, remaining: Int64
        do {
            code = try TOTP.code(secret: spec.secret, algorithm: spec.algorithm, digits: spec.digits, period: spec.period, at: now)
            remaining = period - now % period
            // The next code lets the page wait out a nearly expired one instead of failing.
            next = try TOTP.code(secret: spec.secret, algorithm: spec.algorithm, digits: spec.digits, period: spec.period,
                                 at: now + remaining)
        } catch {
            return ["ok": false, "error": "totp_not_found"]
        }
        try grants.permission(request["grant"], kind: .totp, origin: origin, context: context, entryID: entryID,
                              generation: vault.generation, release: true)
        return ["ok": true, "code": code, "next_code": next, "remaining": Int(remaining), "session_id": sessionID]
    }
}
