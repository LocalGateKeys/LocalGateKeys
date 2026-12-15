import Foundation
import LGKCore
import AppSharedMac

// Browser saves (Windows `browser_broker.py` `_capture_browser`, `_pending_browser`, `_discard_pending_browser`,
// `_clear_pending_browser`, `_save_pending_browser`, `_check_browser`, `_save_browser`): a submitted login waits in
// RAM for the page's Save; the Save needs a gesture nonce (dispatch), an unlocked vault and the app's own confirmation,
// and is written like the editor's saves, through the vault's store, within the free item limit. A page learns only
// whether a username is saved for its origin, never whether a password matches (audit M-3).
// `never_site_browser`, `recall_username_browser` and `step_username_browser` never reach the app: the extension's
// background script answers them itself (browser-extension/background.js), as with the Windows broker.

/// Submitted logins in process RAM (Windows `_pending_store`): one per tab and origin, 90 s at most, tied to the
/// document that captured it (a redirect gets 12 s to land on its new document).
final class PendingSaveBook {
    static let lifetime: TimeInterval = 90
    static let redirectGrace: TimeInterval = 12
    /// At most this many captures; the oldest goes first.
    static let maxItems = 64

    struct Key: Hashable { let tab: Int; let origin: String }
    struct Item {
        let token: String
        let username: String
        let password: String
        /// `new`, `exists`, `deferred` (captured while locked) or `update_only` (no username).
        let status: String
        let created: TimeInterval
        var documentID: String
    }

    private let clock: () -> TimeInterval
    private var items: [Key: Item] = [:]
    var count: Int { items.count }

    init(clock: @escaping () -> TimeInterval) { self.clock = clock }

    var now: TimeInterval { clock() }

    private func prune() {
        let now = clock()
        items = items.filter { now - $0.value.created <= Self.lifetime }
    }

    func put(_ item: Item, tab: Int, origin: String) {
        prune()
        let key = Key(tab: tab, origin: origin)
        items[key] = nil
        while items.count >= Self.maxItems, let oldest = items.min(by: { $0.value.created < $1.value.created })?.key {
            items[oldest] = nil
        }
        items[key] = item
    }

    func remove(_ key: Key) { items[key] = nil }

    /// The capture this document may act on: its own origin's first, else (within the redirect grace) the newest one
    /// of this tab on another origin of the same site. Another document after the grace erases it.
    func find(tab: Int, document: String, origin: String, sameSite: (String, String) -> Bool) -> (key: Key, item: Item)? {
        prune()
        let now = clock()
        var key = Key(tab: tab, origin: origin)
        if items[key] == nil {
            let handoffs = items.filter { $0.key.tab == tab && now - $0.value.created <= Self.redirectGrace
                && sameSite(origin, $0.key.origin) }
            guard let newest = handoffs.max(by: { $0.value.created < $1.value.created }) else { return nil }
            key = newest.key
        }
        guard var item = items[key] else { return nil }
        if item.documentID != document {
            if now - item.created > Self.redirectGrace { items[key] = nil; return nil }
            item.documentID = document
            items[key] = item
        }
        return (key, item)
    }
}

extension MacBrowserBroker {
    func registerSaving() {
        register("capture_browser") { try $0.captureBrowser($1, origin: $2, context: $3) }
        register("pending_browser") { broker, _, origin, context in try broker.pendingBrowser(origin: origin, context: context) }
        register("discard_pending_browser") { broker, request, origin, context in
            let page = try Self.pageContext(context)
            if let found = broker.findPending(page, origin: origin), let token = request["pending_token"] as? String,
               Self.sameBytes(found.item.token, token) {
                broker.pendingSaves.remove(found.key)
            }
            return ["ok": true]
        }
        register("clear_pending_browser") { broker, _, origin, context in
            // Clears a capture when the page logs out.
            if let tab = try? Self.pageContext(context).tab { broker.pendingSaves.remove(.init(tab: tab, origin: origin)) }
            return ["ok": true]
        }
        register("check_browser") { broker, request, origin, _ in try broker.checkBrowser(request, origin: origin) }
        register("save_browser") { try await $0.saveBrowser($1, origin: $2, context: $3) }
        register("save_pending_browser") { try await $0.savePendingBrowser($1, origin: $2, context: $3) }
    }

    // MARK: validation

    /// The extension's context: `[tab id, document id, origin, operation id, ...]`.
    static func pageContext(_ context: String) throws -> (tab: Int, document: String) {
        guard let data = context.data(using: .utf8),
              let array = (try? JSONSerialization.jsonObject(with: data)) as? [Any], array.count >= 2,
              let number = array[0] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue == Double(number.intValue), number.intValue >= 0,
              let document = array[1] as? String, (1...256).contains(document.unicodeScalars.count) else {
            throw BrowserFailure.invalidRequest
        }
        return (number.intValue, document)
    }

    /// Windows `_validate_remote_text`: text, at most `limit` code points, no NUL; empty only when allowed.
    static func remoteText(_ value: Any?, limit: Int, allowEmpty: Bool) throws -> String {
        guard let text = value as? String, allowEmpty || !text.isEmpty, text.unicodeScalars.count <= limit,
              !text.contains("\0") else { throw BrowserFailure.invalidRequest }
        return text
    }

    /// Byte comparison (Swift `==` is canonical equivalence; a stored login must match exactly).
    static func sameBytes(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    private func findPending(_ page: (tab: Int, document: String), origin: String) -> (key: PendingSaveBook.Key, item: PendingSaveBook.Item)? {
        pendingSaves.find(tab: page.tab, document: page.document, origin: origin) { [self] in sameSite($0, $1) }
    }

    // MARK: vault reads

    /// Windows `find_web`: the visible web logins saved for exactly this origin, newest first.
    func webLogins(_ origin: String, in snapshot: (items: [VaultItem], hidden: Set<String>)) -> [VaultItem] {
        snapshot.items.filter { item in
            guard item.kind == "web", !snapshot.hidden.contains(item.id),
                  let raw = item.record["scope"]?.objectValue?["origin"]?.stringValue,
                  let stored = try? Origin.canonicalize(raw) else { return false }
            return Self.sameBytes(stored, origin)
        }.sorted { $0.updatedAt > $1.updatedAt }
    }

    /// `exists` when a login with this username is saved for the origin, else `new` (never the password).
    static func accountStatus(_ logins: [VaultItem], username: String) -> String {
        logins.contains { sameBytes($0.username, username) } ? "exists" : "new"
    }

    /// Whether every saved login with this username still wants save prompts (`policy.save_prompts`).
    static func savePrompts(_ logins: [VaultItem], username: String) -> Bool {
        logins.filter { sameBytes($0.username, username) }.allSatisfy {
            $0.record["policy"]?.objectValue?["save_prompts"] ?? .bool(true) == .bool(true)
        }
    }

    /// `exact`, `password_changed` (with the login to update) or `new`. Runs only behind the app's confirmation.
    static func submission(_ logins: [VaultItem], username: String, password: String) -> (status: String, target: VaultItem?) {
        var target: VaultItem?
        for login in logins where sameBytes(login.username, username) {
            if sameBytes(login.record["password"]?.stringValue ?? "", password) { return ("exact", login) }
            if target == nil { target = login }
        }
        return target.map { ("password_changed", $0) } ?? ("new", nil)
    }

    /// The visible web logins whose URL rows match `origin`.
    func siteLoginIDs(_ origin: String, in snapshot: (items: [VaultItem], hidden: Set<String>)?) -> Set<String> {
        guard let snapshot else { return [] }
        return Set(snapshot.items.filter {
            $0.kind == "web" && !snapshot.hidden.contains($0.id)
                && matcher.matchRank(URLMatcher.entryURLs($0.record), candidate: origin) != nil
        }.map(\.id))
    }

    /// The item-limit reply when a new login does not fit the free plan; checked before the confirmation.
    func itemLimitReply() -> [String: Any]? {
        guard let store = vault.storeSnapshot(), !ItemLimit.allows(.create, snapshot: store, isPro: vault.isPro) else { return nil }
        return Self.itemLimit(ItemLimit.freeItems)
    }

    static func itemLimit(_ limit: Int) -> [String: Any] {
        ["ok": false, "error": "item_limit", "limit": limit,
         "message": "Your free LocalGateKeys holds \(limit) items. Upgrade to Pro for unlimited."]
    }

    /// Review R1: a lookalike origin is refused with its verdict until the page sends `lookalike_confirmed`. The
    /// second value is the imitated host for the confirmation ("" for a mixed-script address), nil when not a lookalike.
    private func lookalikeRefusal(_ origin: String, _ request: [String: Any],
                                  _ snapshot: (items: [VaultItem], hidden: Set<String>)) -> (refusal: [String: Any]?, host: String?) {
        var verdict = siteVerdict(origin, items: snapshot)
        guard verdict["kind"] as? String == "lookalike" else { return (nil, nil) }
        let host = verdict["matched"] as? String ?? ""
        if request["lookalike_confirmed"] as? Bool == true { return (nil, host) }
        verdict["ok"] = false
        verdict["error"] = "lookalike_site"
        return (verdict, nil)
    }

    // MARK: actions

    func captureBrowser(_ request: [String: Any], origin: String, context: String) throws -> [String: Any] {
        let username = try Self.remoteText(request["username"], limit: 512, allowEmpty: true)
        let password = try Self.remoteText(request["password"], limit: 4096, allowEmpty: false)
        let page = try Self.pageContext(context)
        var status = "deferred"
        if username.isEmpty {
            // A password-only step: kept as `update_only`; its save must name one of this site's logins.
            if isUnlocked && !probeAllowed(origin) { return Self.rateLimited }
            status = "update_only"
        } else if isUnlocked, let snapshot = vault.snapshot() {
            guard probeAllowed(origin) else { return Self.rateLimited }
            let logins = webLogins(origin, in: snapshot)
            status = Self.accountStatus(logins, username: username)
            if !Self.savePrompts(logins, username: username) { return ["ok": true, "stored": false, "status": status] }
        }
        let token = GestureBook.randomHex(24)
        pendingSaves.put(.init(token: token, username: username, password: password, status: status,
                               created: pendingSaves.now, documentID: page.document), tab: page.tab, origin: origin)
        return ["ok": true, "stored": true, "pending_token": token, "token": token, "status": status]
    }

    func pendingBrowser(origin: String, context: String) throws -> [String: Any] {
        guard let found = findPending(try Self.pageContext(context), origin: origin) else { return ["ok": true, "pending": false] }
        var reply: [String: Any] = ["ok": true, "pending": true, "pending_token": found.item.token, "token": found.item.token,
                                    "status": found.item.status,
                                    "age_ms": max(0, Int((pendingSaves.now - found.item.created) * 1000))]
        if found.key.origin != origin {
            // A same-site handoff: the page learns that a login for that origin waits, never its username.
            reply["origin"] = found.key.origin
            reply["handoff"] = true
        } else {
            reply["username"] = found.item.username
        }
        return reply
    }

    func checkBrowser(_ request: [String: Any], origin: String) throws -> [String: Any] {
        guard isUnlocked else { return ["ok": true, "locked": true, "status": "locked", "match": false] }
        guard probeAllowed(origin) else { return Self.rateLimited }
        let username = try Self.remoteText(request["username"], limit: 512, allowEmpty: true)
        // Validated, never compared here (audit M-3).
        _ = try Self.remoteText(request["password"], limit: 4096, allowEmpty: false)
        guard let snapshot = vault.snapshot() else { return ["ok": true, "locked": true, "status": "locked", "match": false] }
        let logins = webLogins(origin, in: snapshot)
        // `match` stays for older extensions and is always false.
        return ["ok": true, "locked": false, "match": false, "status": Self.accountStatus(logins, username: username),
                "prompt": Self.savePrompts(logins, username: username)]
    }

    func saveBrowser(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        let username = try Self.remoteText(request["username"], limit: 512, allowEmpty: true)
        let password = try Self.remoteText(request["password"], limit: 4096, allowEmpty: false)
        // A stale save banner may not unlock another session's vault: a sent session id must be the current one.
        if let sent = request["session_id"], !(sent is NSNull) {
            guard isUnlocked, let sent = sent as? String, Self.sameBytes(sent, sessionID) else { throw BrowserFailure.sessionChanged }
        }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let reply = try await saveLogin(origin: origin, username: username, password: password, request: request)
        if reply["ok"] as? Bool == true, let tab = try? Self.pageContext(context).tab {
            pendingSaves.remove(.init(tab: tab, origin: origin))
        }
        return reply
    }

    func savePendingBrowser(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        let page = try Self.pageContext(context)
        guard let found = findPending(page, origin: origin), let token = request["pending_token"] as? String,
              Self.sameBytes(found.item.token, token) else { return ["ok": false, "error": "session_changed"] }
        // Saved for the origin it was typed on, also after a sign-in landed on another subdomain of the site.
        let saveOrigin = found.key.origin
        var edited: String?
        if let raw = request["username"], !(raw is NSNull) {
            guard let text = raw as? String, text.unicodeScalars.count <= 512, !text.contains("\0") else {
                return ["ok": false, "error": "invalid_credential"]
            }
            edited = text
        }
        var target: String?
        if let raw = request["entry_id"], !(raw is NSNull) {
            guard let id = raw as? String, !id.isEmpty, id.unicodeScalars.count <= 128 else {
                return ["ok": false, "error": "invalid_entry_id"]
            }
            target = id
        }
        guard await ensureUnlocked() else { return ["ok": false, "error": "user_cancelled"] }
        let item = found.item
        if item.username.isEmpty {
            // A password-only capture updates a login the user picked; it never creates one, and that login keeps
            // its own username.
            guard let target else { return ["ok": false, "error": "entry_required"] }
            return try await saveInto(target, origin: saveOrigin, username: nil, password: item.password,
                                      request: request, pending: found.key)
        }
        let username = edited ?? item.username
        if let target {
            return try await saveInto(target, origin: saveOrigin, username: username, password: item.password,
                                      request: request, pending: found.key)
        }
        let reply = try await saveLogin(origin: saveOrigin, username: username, password: item.password, request: request)
        if reply["ok"] as? Bool == true { pendingSaves.remove(found.key) }
        return reply
    }

    /// The shared save: lookalike guard, classify, free limit, the app's confirmation, then classify again and write.
    func saveLogin(origin: String, username: String, password: String, request: [String: Any]) async throws -> [String: Any] {
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let (refusal, host) = lookalikeRefusal(origin, request, snapshot)
        if let refusal { return refusal }
        let first = Self.submission(webLogins(origin, in: snapshot), username: username, password: password)
        if first.status == "exact" { return ["ok": true, "status": "existing"] }
        if first.status == "new", let full = itemLimitReply() { return full }
        let target = first.target.map { (Self.label($0), $0.username) }
        let approved = await confirmBrowserSave(origin: origin, username: username, updating: first.status != "new",
                                                lookalikeHost: host, target: target)
        guard isUnlocked, vault.generation == generation else { throw BrowserFailure.sessionChanged }
        guard approved else { return ["ok": false, "error": "user_cancelled" ] }
        // Another request may have saved meanwhile.
        guard let fresh = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let now = Self.submission(webLogins(origin, in: fresh), username: username, password: password)
        if now.status == "exact" { return ["ok": true, "status": "existing"] }
        try write(origin: origin, entryID: now.target?.id, username: username, password: password)
        return ["ok": true, "status": now.target == nil ? "created" : "updated"]
    }

    /// Updates the login the user chose in the save panel; it must be one of the capture origin's logins.
    private func saveInto(_ entryID: String, origin: String, username: String?, password: String,
                          request: [String: Any], pending: PendingSaveBook.Key) async throws -> [String: Any] {
        let generation = vault.generation
        guard let snapshot = vault.snapshot() else { throw BrowserFailure.sessionChanged }
        let (refusal, host) = lookalikeRefusal(origin, request, snapshot)
        if let refusal { return refusal }
        guard siteLoginIDs(origin, in: snapshot).contains(entryID),
              let entry = snapshot.items.first(where: { $0.id == entryID }) else { return ["ok": false, "error": "entry_not_for_site"] }
        let name = username ?? entry.username
        if Self.sameBytes(entry.username, name), Self.sameBytes(entry.record["password"]?.stringValue ?? "", password) {
            pendingSaves.remove(pending)
            return ["ok": true, "status": "existing"]
        }
        let approved = await confirmBrowserSave(origin: origin, username: name, updating: true, lookalikeHost: host,
                                                target: (Self.label(entry), entry.username))
        guard isUnlocked, vault.generation == generation else { throw BrowserFailure.sessionChanged }
        guard approved else { return ["ok": false, "error": "user_cancelled"] }
        guard siteLoginIDs(origin, in: vault.snapshot()).contains(entryID) else { return ["ok": false, "error": "entry_not_for_site"] }
        try write(origin: origin, entryID: entryID, username: username, password: password)
        pendingSaves.remove(pending)
        return ["ok": true, "status": "updated", "entry_id": entryID]
    }

    private static func label(_ item: VaultItem) -> String { item.record["label"]?.stringValue ?? item.title }

    /// Writes like the editor: a new login (only within the free limit) or the new password on `entryID` (the old
    /// one goes to its encrypted history; `username` nil keeps the login's own). One commit through the store; a
    /// commit raced by another writer is redone once on the new state.
    private func write(origin: String, entryID: String?, username: String?, password: String) throws {
        func attempt() throws {
            guard var store = vault.storeSnapshot() else { throw BrowserFailure.sessionChanged }
            let now = Int64(Date().timeIntervalSince1970)
            if let entryID {
                guard store.meta[entryID]?.deleted != true, case .object(let wrapper)? = store.records[entryID],
                      case .object(let stored)? = wrapper["record"] else { throw BrowserFailure.sessionChanged }
                var record = VaultImporter.withNewPassword(stored, password, at: now)
                if let username { record["username"] = .string(username) }
                guard VaultImporter.put(record, ns: .entry, into: &store) != nil else { throw BrowserFailure.invalidRequest }
                try vault.commit(store, changed: entryID, created: false)
                return
            }
            guard ItemLimit.allows(.create, snapshot: store, isPro: vault.isPro) else {
                throw BrowserFailure.itemLimit(ItemLimit.freeItems)
            }
            var record = EditorModel.newRecord(kind: .web, now: now, random: SystemRandomSource())
            record["label"] = .string(OriginLabel.friendly(origin))
            record["username"] = .string(username ?? "")
            record["password"] = .string(password)
            record["scope"] = .object(["origin": .string(origin)])
            guard let id = VaultImporter.put(record, ns: .entry, into: &store, isNew: true) else {
                throw BrowserFailure.invalidRequest
            }
            try vault.commit(store, changed: id, created: true)
        }
        do { try attempt() } catch LocalStoreError.stale { try attempt() }
    }

    // MARK: the app's confirmation

    /// The trusted confirmation of every browser save (the page's Save button can be imitated): the canonical origin
    /// and username, the login an update replaces, and the lookalike warning the page already showed.
    private func confirmBrowserSave(origin: String, username: String, updating: Bool, lookalikeHost: String?,
                                    target: (title: String, username: String)?) async -> Bool {
        let none = String(localized: "browser.save.none", defaultValue: "(none)")
        let profile = vault.profile.name
        // The page chose this text: one line, capped, so it cannot add lines of its own to the app's dialog.
        let username = Self.oneLine(username)
        let details = String(localized: "browser.save.details",
                             defaultValue: "Profile: \(profile)\nOrigin: \(origin)\nUsername: \(username.isEmpty ? none : username)")
        var lines = details + "\n"
        if let target {
            let title = Self.oneLine(target.title), current = Self.oneLine(target.username)
            lines += String(localized: "browser.save.target",
                            defaultValue: "Login to update: \(title.isEmpty ? String(localized: "browser.save.untitled", defaultValue: "(untitled)") : title)\nIts current username: \(current.isEmpty ? none : current)") + "\n"
            if current != username {
                lines += String(localized: "browser.save.usernameChange",
                                defaultValue: "The username will change from \(current.isEmpty ? none : current) to \(username.isEmpty ? none : username).") + "\n"
            }
        }
        if let lookalikeHost {
            let warning = lookalikeHost.isEmpty
                ? String(localized: "browser.save.mixedWarning",
                         defaultValue: "Warning: \(origin) mixes letters from different alphabets, a common phishing trick.")
                : String(localized: "browser.save.lookalikeWarning",
                         defaultValue: "Warning: \(origin) looks like \(lookalikeHost), which you saved, but it is a different site.")
            return await ui.confirmSave(
                title: String(localized: "browser.save.lookalikeTitle", defaultValue: "Save login on a lookalike site?"),
                message: lines + "\n" + warning + " " + String(localized: "browser.save.lookalikeQuestion", defaultValue: "Save this login for it anyway?"))
        }
        if updating {
            return await ui.confirmSave(
                title: String(localized: "browser.save.updateTitle", defaultValue: "Update password?"),
                message: lines + "\n" + String(localized: "browser.save.updateQuestion",
                                               defaultValue: "Replace the stored password? The previous password is kept in encrypted history."))
        }
        return await ui.confirmSave(
            title: String(localized: "browser.save.newTitle", defaultValue: "Save new login?"),
            message: lines + "\n" + String(localized: "browser.save.newQuestion",
                                           defaultValue: "Save this login from the browser in LocalGateKeys?"))
    }

    /// Whitespace runs as one space, bidi controls dropped, at most 200 characters (a page picks the target's title
    /// and the username).
    private static func oneLine(_ text: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if v == 0x200E || v == 0x200F || (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v) { continue }
            scalars.append(scalar)
        }
        return String(String(scalars).split(whereSeparator: \.isWhitespace).joined(separator: " ").prefix(200))
    }
}
