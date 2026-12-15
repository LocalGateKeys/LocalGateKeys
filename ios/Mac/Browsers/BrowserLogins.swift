import Foundation
import LGKCore
import AppSharedMac

// Login fills (Windows `browser_broker.py` `_begin_browser`, `_release_browser`, `_begin_gesture_browser`,
// `_fill_grant_browser`, `_validate_browser`, `_submit_browser`, `_cancel_browser`): the page's picker gets metadata
// only, and a password leaves the app once, for the login picked under a grant bound to the page.
extension MacBrowserBroker {
    func registerLogins() {
        register("begin_browser") { try await $0.beginBrowser($1, origin: $2, context: $3) }
        register("get_browser") { try await $0.releaseBrowser($1, origin: $2, context: $3) }
        register("begin_gesture_browser") { broker, request, origin, context in
            // A nonce for stand-alone save flows: no vault access.
            guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
            return ["ok": true].merging(broker.gestures.fields(origin: origin, context: context)) { a, _ in a }
        }
        register("fill_grant_browser") { try $0.fillGrantBrowser($1, origin: $2, context: $3) }
        register("validate_browser") { broker, request, origin, context in
            try broker.loginPermission(request, origin: origin, context: context)
            return ["ok": true]
        }
        register("submit_browser") { try $0.submitBrowser($1, origin: $2, context: $3) }
        register("cancel_browser") { broker, request, _, _ in
            broker.grants.revoke(request["grant"] as? String ?? "")
            return ["ok": true]
        }
    }

    /// The logins this page may offer: web logins AutoFill does not leave out, not fill-never, matching `pageURL`.
    /// Sorted like the Windows picker: match mode, favourites first, label, user name.
    func loginChoices(pageURL: String, items: [VaultItem], hidden: Set<String>) -> [BrowserChoice] {
        var choices: [BrowserChoice] = []
        for item in items where item.kind == "web" && !hidden.contains(item.id) {
            guard Self.fillPolicy(item.record) != "never" else { continue }
            guard let rank = matcher.matchRank(URLMatcher.entryURLs(item.record), candidate: pageURL) else { continue }
            choices.append(BrowserChoice(kind: .login, entryID: item.id, label: item.title,
                                         username: item.username, favorite: item.favorite,
                                         requireMasterPassword: MacAccess.requiresMasterPassword(item.record),
                                         match: URLMatchMode.allCases[rank].rawValue))
        }
        return choices.sorted { a, b in
            let ra = URLMatchMode(rawValue: a.match ?? "")?.rank ?? 0, rb = URLMatchMode(rawValue: b.match ?? "")?.rank ?? 0
            if ra != rb { return ra < rb }
            if a.favorite != b.favorite { return a.favorite }
            let la = Casefold.fold(a.label), lb = Casefold.fold(b.label)
            if !Scalars.equal(la, lb) { return Scalars.less(la, lb) }
            return Scalars.less(Casefold.fold(a.username), Casefold.fold(b.username))
        }
    }

    static func fillPolicy(_ record: [String: JSONValue]) -> String {
        record["policy"]?.objectValue?["fill"]?.stringValue ?? "click"
    }

    /// Windows `may_sign_in`: fill on click, and sign-in on for this login (or inherited from "Fill and sign in",
    /// which this Mac leaves off).
    static func maySignIn(_ record: [String: JSONValue], profileEnabled: Bool = false) -> Bool {
        let policy = record["policy"]?.objectValue ?? [:]
        let signIn = policy["sign_in"]?.stringValue ?? "inherit"
        return fillPolicy(record) == "click" && (signIn == "enabled" || (signIn == "inherit" && profileEnabled))
    }

    private func loginReply(_ choices: [BrowserChoice], origin: String, context: String) -> [String: Any] {
        let grant = grants.grant(kind: .login, origin: origin, context: context, ids: choices.map(\.entryID),
                                 generation: vault.generation)
        let profile = vault.profile
        var reply: [String: Any] = ["ok": true, "choices": choices.map(\.loginReply), "grant": grant, "origin": origin,
                                    "session_id": sessionID, "profile": ["name": profile.name, "color": profile.color]]
        reply.merge(gestures.fields(origin: origin, context: context)) { a, _ in a }
        return reply
    }

    func beginBrowser(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        if !isUnlocked {
            guard await ui.unlock(), isUnlocked else { return ["ok": false, "error": "user_cancelled"] }
        }
        let pageURL = try Self.pageURL(request, origin: origin)
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let choices = loginChoices(pageURL: pageURL, items: snapshot.items, hidden: snapshot.hidden)
        guard !choices.isEmpty else { return ["ok": false, "error": "not_found"] }
        guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
        return loginReply(choices, origin: origin, context: context)
    }

    func loginPermission(_ request: [String: Any], origin: String, context: String,
                         release: Bool = false, submit: Bool = false) throws {
        try grants.permission(request["grant"], kind: .login, origin: origin, context: context, entryID: request["entry_id"],
                              generation: vault.generation, release: release, submit: submit)
    }

    /// The login `entryID` from `snapshot` if it is still a web login for this page; `sessionChanged` otherwise.
    private func liveLogin(_ entryID: String, pageURL: String, in snapshot: (items: [VaultItem], hidden: Set<String>)?) throws -> VaultItem {
        guard let snapshot, let item = snapshot.items.first(where: { $0.id == entryID }), item.kind == "web",
              matcher.matchRank(URLMatcher.entryURLs(item.record), candidate: pageURL) != nil else {
            throw BrowserFailure.sessionChanged
        }
        return item
    }

    func releaseBrowser(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        try loginPermission(request, origin: origin, context: context)
        let pageURL = try Self.pageURL(request, origin: origin)
        guard let entryID = request["entry_id"] as? String else { throw BrowserFailure.sessionChanged }
        let generation = vault.generation
        let snapshot = vault.snapshot()
        var item = try liveLogin(entryID, pageURL: pageURL, in: snapshot)
        if Self.fillPolicy(item.record) == "never" { return ["ok": false, "error": "fill_disabled"] }
        if snapshot?.hidden.contains(entryID) != false { throw BrowserFailure.sessionChanged }
        if MacAccess.requiresMasterPassword(item.record) {
            let choice = BrowserChoice(kind: .login, entryID: item.id, label: item.title, username: item.username,
                                       favorite: item.favorite, requireMasterPassword: true)
            guard await ui.confirm(choice, origin: origin) else { return ["ok": false, "error": "user_cancelled"] }
            guard vault.generation == generation else { throw BrowserFailure.sessionChanged }
            let fresh = vault.snapshot()
            item = try liveLogin(entryID, pageURL: pageURL, in: fresh)
            if fresh?.hidden.contains(entryID) != false || Self.fillPolicy(item.record) == "never" {
                throw BrowserFailure.sessionChanged
            }
        }
        try loginPermission(request, origin: origin, context: context, release: true)
        let usernameOnly = request["username_only"] as? Bool == true
        var credential: [String: Any] = ["entry_id": item.id, "username": item.username, "origin": origin]
        if !usernameOnly { credential["password"] = item.record["password"]?.stringValue ?? "" }
        return ["ok": true, "credential": credential, "sign_in": !usernameOnly && Self.maySignIn(item.record)]
    }

    func submitBrowser(_ request: [String: Any], origin: String, context: String) throws -> [String: Any] {
        try loginPermission(request, origin: origin, context: context, submit: true)
        guard let entryID = request["entry_id"] as? String, let snapshot = vault.snapshot(),
              let item = snapshot.items.first(where: { $0.id == entryID }), Self.maySignIn(item.record) else {
            return ["ok": false, "error": "sign_in_disabled"]
        }
        return ["ok": true, "submit": true]
    }

    /// An AI agent's approved sign-in: only after the user's click in a sign-in field; the armed grant is used up by
    /// `agentOffer`. The reply is a normal login offer limited to the logins the user approved for the agent.
    func fillGrantBrowser(_ request: [String: Any], origin: String, context: String) throws -> [String: Any] {
        guard isUnlocked else { return ["ok": false, "error": "not_found"] }
        let pageURL = try Self.pageURL(request, origin: origin)
        switch agentOffer(origin, pageURL) {
        case .notFound:
            return ["ok": false, "error": "not_found"]
        case .passkey(let message):
            return ["ok": false, "error": "agent_passkey", "message": message]
        case .logins(let ids, let outcome):
            let allowed = Set(ids)
            let snapshot = vault.snapshot()
            let choices = snapshot.map { loginChoices(pageURL: pageURL, items: $0.items, hidden: $0.hidden) }?
                .filter { allowed.contains($0.entryID) && !$0.requireMasterPassword } ?? []
            outcome(choices.isEmpty ? "none" : "picker")
            guard !choices.isEmpty else { return ["ok": false, "error": "not_found"] }
            var reply = loginReply(choices, origin: origin, context: context)
            reply["agent"] = true
            return reply
        }
    }

    /// `agentOffer` on this Mac: `MacAgentGate`'s armed grant for the page's exact host (used up here) and the logins
    /// the user approved for the agent.
    static func macAgentOffer(origin: String, pageURL: String) -> AgentOfferResult {
        let gate = MacAgentGate.shared
        guard let grant = gate.core.takeForOrigin(origin) else {
            if gate.core.passkeyPending(origin) {
                return .passkey(String(localized: "agents.page.usePasskey",
                                       defaultValue: "This sign-in uses a passkey. Choose the site's passkey sign-in."))
            }
            return .notFound
        }
        guard let vault = gate.vault() else { gate.core.finish(grant, outcome: "none"); return .notFound }
        let ids = AgentFillOffer.choices(grant: grant, pageURL: pageURL, vault: vault, matcher: gate.matcher).map(\.entryID)
        guard !ids.isEmpty else { gate.core.finish(grant, outcome: "none"); return .notFound }
        return .logins(ids, outcome: { gate.core.finish(grant, outcome: $0) })
    }
}
