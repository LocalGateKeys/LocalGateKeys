import Foundation
import LGKCore
import AppSharedMac

// The Chrome, Edge and Firefox broker (Windows `browser_broker.py` `BrowserBroker.dispatch_remote`): the same wire
// protocol (protocol 2, the same action names, reply fields and error codes), answered on the main actor for each
// request `lgk-native-host` forwards over `browser.sock`. This file holds the dispatch and the shared state; the
// actions live in BrowserLogins.swift, BrowserSaving.swift, BrowserSiteChecks.swift, BrowserTOTP.swift, BrowserIdentities.swift,
// BrowserCards.swift and BrowserPasskeys.swift, the picker in BrowserPickerPanel.swift.

/// One row of the app's picker: a login, a 2FA login, an identity or a card. Metadata only, never a secret.
struct BrowserChoice: Equatable, Sendable, Identifiable {
    enum Kind: String, Sendable { case login, totp, identity, card }

    let kind: Kind
    let entryID: String
    let label: String
    /// The user name (logins, 2FA); empty for identities and cards.
    let username: String
    let favorite: Bool
    /// Releasing it asks for the master password (`policy.require_master_password`, expired or unknown rules).
    let requireMasterPassword: Bool
    /// The URL match mode (`exact_origin`, `host`, `base_domain`, `starts_with`); nil for kinds without one.
    let match: String?
    /// A second line for identities and cards ("•••• 6411"); never a full number.
    let detail: String?

    var id: String { kind.rawValue + ":" + entryID }

    init(kind: Kind, entryID: String, label: String, username: String = "", favorite: Bool = false,
         requireMasterPassword: Bool = false, match: String? = nil, detail: String? = nil) {
        self.kind = kind; self.entryID = entryID; self.label = label; self.username = username
        self.favorite = favorite; self.requireMasterPassword = requireMasterPassword; self.match = match; self.detail = detail
    }

    /// The `begin_browser` choice shape: `{entry_id, username, label, favorite, require_master_password, match}`.
    var loginReply: [String: Any] {
        ["entry_id": entryID, "username": username, "label": label, "favorite": favorite,
         "require_master_password": requireMasterPassword, "match": match ?? URLMatchMode.exactOrigin.rawValue]
    }
}

/// What the broker asks the user on this Mac. Tests inject a fake.
@MainActor
protocol BrowserPrompting: AnyObject {
    /// Shows `choices` for `origin` and waits: the chosen row, or nil when cancelled, closed or timed out. A row with
    /// `requireMasterPassword` is returned only after the master password was confirmed.
    func pick(_ choices: [BrowserChoice], origin: String, kind: BrowserChoice.Kind) async -> BrowserChoice?
    /// Brings the unlock screen forward and waits: true once the vault is unlocked, false when it stays locked.
    func unlock() async -> Bool
    /// Asks for the master password (strict logins) before `choice` is released: true once confirmed.
    func confirm(_ choice: BrowserChoice, origin: String) async -> Bool
    /// The trusted confirmation of a browser save (`title`, `message`): true only for Save.
    func confirmSave(title: String, message: String) async -> Bool
    /// The trusted approval of a fill (2FA code, identity or card fields), in the same prompt slot: true only for Fill.
    func approve(title: String, message: String) async -> Bool
    /// A passkey create (`accounts` empty: Save) or sign-in (pick one of `accounts`), with "Use browser", in the same
    /// prompt slot.
    func passkey(title: String, message: String, accounts: [BrowserChoice]) async -> BrowserPasskeyAnswer
    /// Verifies the user for a passkey (Touch ID when on, else the master password): true once verified.
    func verifyUser(reason: String) async -> Bool
    /// Closes the open prompt as a cancel (nil, false), freeing the prompt slot.
    func cancelPrompt()
}

/// The broker's prompts under one request deadline: each prompt gets at most `promptLimit` seconds and never runs
/// past `deadline` (refused at once when no time is left); a cancelled request closes its prompt.
@MainActor
final class BrowserPromptDeadline: BrowserPrompting {
    /// From dispatch: shorter than the host's 115 s main-actor wait and its 120 s reply timeout.
    static let requestBudget: TimeInterval = 110
    static let promptLimit: TimeInterval = 100

    let base: BrowserPrompting
    private let clock: () -> TimeInterval
    /// The running interactive request's deadline (clock time); nil: a fresh budget from now.
    var deadline: TimeInterval?

    init(_ base: BrowserPrompting, clock: @escaping () -> TimeInterval) { self.base = base; self.clock = clock }

    private func run<T>(_ refused: T, _ body: () async -> T) async -> T {
        let remaining = (deadline ?? clock() + Self.requestBudget) - clock()
        guard remaining > 0, !Task.isCancelled else { return refused }
        let limit = min(Self.promptLimit, remaining)
        let timer = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(limit))
            if !Task.isCancelled { self?.base.cancelPrompt() }
        }
        defer { timer.cancel() }
        return await withTaskCancellationHandler {
            await body()
        } onCancel: {
            Task { @MainActor [weak self] in self?.base.cancelPrompt() }
        }
    }

    func pick(_ choices: [BrowserChoice], origin: String, kind: BrowserChoice.Kind) async -> BrowserChoice? {
        await run(nil) { await base.pick(choices, origin: origin, kind: kind) }
    }
    func unlock() async -> Bool { await run(false) { await base.unlock() } }
    func confirm(_ choice: BrowserChoice, origin: String) async -> Bool {
        await run(false) { await base.confirm(choice, origin: origin) }
    }
    func confirmSave(title: String, message: String) async -> Bool {
        await run(false) { await base.confirmSave(title: title, message: message) }
    }
    func approve(title: String, message: String) async -> Bool {
        await run(false) { await base.approve(title: title, message: message) }
    }
    func passkey(title: String, message: String, accounts: [BrowserChoice]) async -> BrowserPasskeyAnswer {
        await run(.cancel) { await base.passkey(title: title, message: message, accounts: accounts) }
    }
    func verifyUser(reason: String) async -> Bool { await run(false) { await base.verifyUser(reason: reason) } }
    func cancelPrompt() { base.cancelPrompt() }
}

/// The open vault as the broker reads it. Nil snapshot while locked (or a second session).
@MainActor
protocol BrowserVault: AnyObject {
    /// Changes on every lock and unlock: grants and the session id belong to one generation.
    var generation: Int { get }
    /// Unlocked real vault; never loads the store.
    var isUnlocked: Bool { get }
    /// Live items and the ids travel mode hides on this Mac right now.
    func snapshot() -> (items: [VaultItem], hidden: Set<String>)?
    var profile: (name: String, color: String) { get }
    /// The store as it is now, for a save; nil while locked (or a second session).
    func storeSnapshot() -> StoreSnapshot?
    /// Commits `snapshot` through the app's store (`MacLockModel.store`); `changed` is the item written.
    func commit(_ snapshot: StoreSnapshot, changed: String, created: Bool) throws
    /// Commits `snapshot` with `removed` deleted (a discarded passkey create), logged as a delete.
    func commitDiscard(_ snapshot: StoreSnapshot, removed: String) throws
    /// Pro (no item limit).
    var isPro: Bool { get }
    /// Opaque id of a (page origin, saved origin) pair for a remembered "same account" answer; nil without a key.
    func pairID(origin: String, saved: String) -> String?
}

/// A request the broker refuses after validation (Windows `StaleSession`, `ItemLimitReached`, `ValueError`).
enum BrowserFailure: Error, Equatable {
    case sessionChanged
    case invalidRequest
    case itemLimit(Int)
}

/// Broker-issued gesture nonces: 16 random bytes (32 hex characters), single use, bound to origin and browser
/// context, expiring after `ttl` seconds.
final class GestureBook {
    static let ttl: TimeInterval = 30
    static let maxNonces = 64

    private struct Nonce { let origin: String; let context: String; let created: TimeInterval }
    private let clock: () -> TimeInterval
    private var nonces: [(key: String, value: Nonce)] = []

    init(clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) { self.clock = clock }

    private func prune() {
        let now = clock()
        nonces.removeAll { now - $0.value.created > Self.ttl }
    }

    func issue(origin: String, context: String) -> String {
        prune()
        while nonces.count >= Self.maxNonces { nonces.removeFirst() }
        let nonce = Self.randomHex(16)
        nonces.append((nonce, Nonce(origin: origin, context: context, created: clock())))
        return nonce
    }

    /// `gesture_nonce` and `gesture_expires_in` for a reply.
    func fields(origin: String, context: String) -> [String: Any] {
        ["gesture_nonce": issue(origin: origin, context: context), "gesture_expires_in": Int(Self.ttl)]
    }

    /// An error reply, or nil when the request carries gesture proof. A nonce is used up only on success, so a
    /// request from the wrong tab cannot burn a nonce the right tab still needs. `grantBound` actions already hold a
    /// grant from a gestured begin; stand-alone ones also accept no legacy `user_gesture` (compat is off).
    func check(_ request: [String: Any], origin: String, context: String, grantBound: Bool) -> [String: Any]? {
        if let raw = request["gesture_nonce"], !(raw is NSNull) {
            prune()
            guard let nonce = raw as? String, let index = nonces.firstIndex(where: { $0.key == nonce }),
                  nonces[index].value.origin == origin, nonces[index].value.context == context else {
                return ["ok": false, "error": "gesture_nonce_invalid",
                        "message": "The gesture expired or belongs to another page. Click again."]
            }
            nonces.remove(at: index)
            return nil
        }
        if !grantBound && request["user_gesture"] as? Bool != true { return ["ok": false, "error": "user_gesture_required"] }
        return ["ok": false, "error": "gesture_nonce_required",
                "message": "Update the browser extension: this action needs a fresh gesture nonce."]
    }

    static func randomHex(_ bytes: Int) -> String {
        var data = [UInt8](repeating: 0, count: bytes)
        for i in data.indices { data[i] = UInt8.random(in: 0...255) }
        return data.map { String(format: "%02x", $0) }.joined()
    }
}

/// Fill grants (Windows `SessionGuard.grant` / `permission`): each names its kind, page origin, browser context and
/// the offered items, belongs to one unlock generation, and releases once; validate and submit follow within 8 s.
final class GrantBook {
    static let ttl: TimeInterval = 90
    static let maxGrants = 128

    private struct Grant {
        let kind: BrowserChoice.Kind
        let origin: String
        let context: String
        let ids: Set<String>
        let generation: Int
        var until: TimeInterval
        var released = false
        var submitted = false
        var entryID: String?
    }

    private let clock: () -> TimeInterval
    private var grants: [String: Grant] = [:]
    private var order: [String] = []

    init(clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) { self.clock = clock }

    func grant(kind: BrowserChoice.Kind, origin: String, context: String, ids: [String], generation: Int) -> String {
        let now = clock()
        for token in order where (grants[token]?.until ?? 0) <= now { grants[token] = nil }
        order.removeAll { grants[$0] == nil }
        while order.count >= Self.maxGrants { grants[order.removeFirst()] = nil }
        let token = GestureBook.randomHex(32)
        grants[token] = Grant(kind: kind, origin: origin, context: context, ids: Set(ids), generation: generation,
                              until: now + Self.ttl)
        order.append(token)
        return token
    }

    /// Throws `sessionChanged` unless `token` is a live grant of `kind` for this origin, context, item and generation.
    func permission(_ token: Any?, kind: BrowserChoice.Kind, origin: String, context: String, entryID: Any?,
                    generation: Int, release: Bool = false, submit: Bool = false) throws {
        guard let token = token as? String, let entryID = entryID as? String, var grant = grants[token],
              grant.kind == kind, grant.until > clock(), grant.origin == origin, grant.context == context,
              grant.ids.contains(entryID), grant.generation == generation else { throw BrowserFailure.sessionChanged }
        if release {
            if grant.released { throw BrowserFailure.sessionChanged }
            grant.released = true
            grant.entryID = entryID
            grant.until = min(grant.until, clock() + 8)
        }
        if submit {
            guard grant.released, !grant.submitted, grant.entryID == entryID else { throw BrowserFailure.sessionChanged }
            grant.submitted = true
        }
        grants[token] = grant
    }

    func revoke(_ token: String) { grants[token] = nil; order.removeAll { $0 == token } }
}

/// The bound on the popup's Unlock button (Windows `UNLOCK_PROMPT_LIMIT`, `_WINDOW`, `_COOLDOWN`): at most `limit`
/// prompts in a `window` second window, and none for `cooldown` seconds after a prompt that ended without an unlock.
final class UnlockPromptBook {
    static let limit = 4
    static let window: TimeInterval = 60
    static let cooldown: TimeInterval = 5

    private let clock: () -> TimeInterval
    private var log: [TimeInterval] = []
    private var quietUntil: TimeInterval = 0

    init(clock: @escaping () -> TimeInterval) { self.clock = clock }

    /// Counts one prompt when it is within the budget and past the cool-down.
    func allowed() -> Bool {
        let now = clock()
        if now < quietUntil { return false }
        log.removeAll { now - $0 >= Self.window || now < $0 }
        if log.count >= Self.limit { return false }
        log.append(now)
        return true
    }

    /// A prompt ended without an unlock: the cool-down starts.
    func cancelled() { quietUntil = clock() + Self.cooldown }
}

@MainActor
final class MacBrowserBroker {
    static let protocolVersion = 2
    static let identityProtocol = 1
    static let cardProtocol = 1
    static let passkeyProtocol = 1

    typealias Handler = @MainActor (MacBrowserBroker, [String: Any], String, String) async throws -> [String: Any]

    /// Requests that must prove continuity from a user gesture (Windows `_GESTURE_GATES`): "grant" actions hold a
    /// grant from a gestured begin; "gesture" actions are stand-alone saves.
    static let gestureGates: [String: Bool] = ["get_browser": true, "get_totp_browser": true, "release_card_browser": true,
                                               "save_browser": false, "save_pending_browser": false,
                                               "save_generated_browser": false]
    /// One of these at a time (the app shows at most one prompt).
    static let interactive: Set<String> = [
        "begin_browser", "get_browser", "save_browser", "save_pending_browser", "begin_identity_browser",
        "approve_identity_browser", "release_identity_browser", "begin_card_browser", "approve_card_browser",
        "release_card_browser", "begin_totp_browser", "get_totp_browser", "passkey_create_browser", "passkey_get_browser",
        "save_generated_browser",
    ]
    static let passkeyActions: Set<String> = ["passkey_create_browser", "passkey_get_browser", "passkey_confirm_browser",
                                              "passkey_discard_browser"]

    let vault: BrowserVault
    /// The prompts, under the running request's deadline.
    let ui: BrowserPromptDeadline
    let settings: () -> Bool
    let version: String
    let matcher: URLMatcher
    let gestures: GestureBook
    let grants: GrantBook
    /// Submitted logins waiting for the page's Save (BrowserSaving.swift).
    let pendingSaves: PendingSaveBook
    /// The per-site budget of `check_browser`, `capture_browser`, `site_logins_browser` and `new_site_username_browser`.
    let probes: ProbeBook
    let clock: () -> TimeInterval
    /// One-use identity and card approvals (BrowserIdentities.swift).
    let fillApprovals: FillApprovalBook
    /// Wall time for 2FA codes.
    var now: () -> Date = Date.init
    /// Settings › Ask before releasing 2FA codes (Windows `totp_confirm`).
    var totpConfirm: () -> Bool = { MacExtraSettings.totpConfirm(AppSettings.shared.defaults) }
    /// 2FA lock: the unlocked 2FA key, nil while the codes are locked (`get_totp_browser` then answers `totp_locked`).
    var totpKeys: @MainActor () -> TOTPLockKeys? = { TwoFactorLock.shared.currentKeys() }
    /// Settings › Offer passkeys (Windows `passkeys_enabled`).
    var passkeysEnabled: () -> Bool = { AppSettings.shared.offerPasskeys }
    /// The bundled passkey directory for `passkey_hint_browser`.
    lazy var siteFeatures: SiteFeatures = SiteFeatures.bundled()
    /// Origin (or frame and top site) -> end of its passkey cooldown.
    var passkeyCooldowns: [String: TimeInterval] = [:]
    /// Creates waiting for the page's confirm or discard (BrowserPasskeys.swift).
    let passkeyPending: PasskeyPendingBook
    private(set) var busy = false
    private var handlers: [String: Handler] = [:]
    private var session: (generation: Int, token: String)?
    /// An AI agent's armed sign-in for this page (`fill_grant_browser`): the approved logins, or an error code.
    var agentOffer: @MainActor (_ origin: String, _ pageURL: String) -> AgentOfferResult = { _, _ in .notFound }
    /// Recently generated passwords of the open vault (contract 2026-12-01, BrowserGenerated.swift); tests inject theirs.
    var generatedHistory: @MainActor () -> GeneratedHistoryBox? = { GeneratedHistoryBox.shared }
    /// Copies a value the extension asked the app to copy (G7): the Mac pasteboard is cleared after the app's
    /// timeout only if it still holds this copy (`MacClipboard`, changeCount unchanged).
    var copyGenerated: @MainActor (String) -> Void = { value in
        MacClipboard.shared.copy(value, concealed: true)
    }
    /// The app's clipboard timeout in seconds (`clear_seconds` of a kept record; Settings › clipboard expiry).
    var generatedClearSeconds: @MainActor () -> Int = { Int(AppSettings.shared.clipboardExpiry.rawValue) }
    /// The bound on `record_generated_browser` (BrowserGenerated.swift).
    let generatedRecords: GeneratedRecordBook
    /// The bound on the popup's Unlock button (`unlock_browser`).
    let unlockPrompts: UnlockPromptBook

    /// `logins` carries the approved ids and records the grant's outcome ("picker" or "none") once filtered.
    enum AgentOfferResult { case notFound, passkey(String), logins([String], outcome: (String) -> Void) }

    init(vault: BrowserVault, ui: BrowserPrompting, settings: @escaping () -> Bool,
         version: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0",
         matcher: URLMatcher = SafariSaveService.bundledMatcher(),
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.vault = vault; self.ui = BrowserPromptDeadline(ui, clock: clock); self.settings = settings; self.version = version; self.matcher = matcher
        gestures = GestureBook(clock: clock)
        grants = GrantBook(clock: clock)
        pendingSaves = PendingSaveBook(clock: clock)
        probes = ProbeBook(clock: clock)
        fillApprovals = FillApprovalBook(clock: clock)
        passkeyPending = PasskeyPendingBook(clock: clock)
        generatedRecords = GeneratedRecordBook(clock: clock)
        unlockPrompts = UnlockPromptBook(clock: clock)
        self.clock = clock
        registerLogins()
        registerSaving()
        registerSiteChecks()
        registerTOTP()
        registerIdentities()
        registerCards()
        registerPasskeys()
        registerGenerated()
        register("unlock_browser") { broker, request, _, _ in await broker.unlockBrowser(request) }
    }

    convenience init(lock: MacLockModel, ui: BrowserPrompting, settings: @escaping () -> Bool) {
        self.init(vault: MacLockBrowserVault(lock: { lock }), ui: ui, settings: settings)
    }

    /// Adds an action (saves, 2FA, identities, cards, passkeys register theirs).
    func register(_ action: String, _ handler: @escaping Handler) { handlers[action] = handler }

    var isUnlocked: Bool { vault.isUnlocked }

    /// The unlock session's id (`session_id`): new for every unlock.
    var sessionID: String {
        if let session, session.generation == vault.generation { return session.token }
        let token = GestureBook.randomHex(32)
        session = (vault.generation, token)
        return token
    }

    func dispatch(_ request: [String: Any], peer: BrowserPeer) async -> [String: Any] {
        let action = request["action"] as? String
        if action == "ping" {
            // Unauthenticated metadata: no lease, profile or settings.
            return ["ok": true, "version": version, "locked": !isUnlocked]
        }
        guard peer.browserVerified else { return ["ok": false, "error": "caller_not_browser", "stage": "peer"] }
        guard Self.matches(request["protocol"], Self.protocolVersion) else {
            return ["ok": false, "error": "version_mismatch",
                    "message": "Update and reload both the extension and desktop app (protocol 2)."]
        }
        guard settings() else { return ["ok": false, "error": "integration_disabled"] }
        // A popup copy on a tab that is not a web page carries no origin and no page context (G6).
        if action == "record_generated_browser" { return recordGeneratedRequest(request) }
        do {
            // The extension's timeout cancel carries no family protocol field: a cancel releases nothing.
            let timeoutCancel = action == "cancel_identity_browser" || action == "cancel_card_browser"
            if let action, action.hasSuffix("_identity_browser"), !timeoutCancel,
               !Self.matches(request["identity_protocol"], Self.identityProtocol) {
                return ["ok": false, "error": "version_mismatch", "message": "Update and reload the identity-fill extension."]
            }
            if let action, action.hasSuffix("_card_browser"), !timeoutCancel,
               !Self.matches(request["card_protocol"], Self.cardProtocol) {
                return ["ok": false, "error": "version_mismatch", "message": "Update and reload the card-fill extension."]
            }
            if let action, Self.passkeyActions.contains(action), !Self.matches(request["passkey_protocol"], Self.passkeyProtocol) {
                return ["ok": false, "error": "version_mismatch", "message": "Update and reload the passkey extension."]
            }
            guard let rawOrigin = request["origin"] as? String, let origin = try? Origin.canonicalize(rawOrigin) else {
                throw BrowserFailure.invalidRequest
            }
            guard let context = request["context"] as? String, (16...8192).contains(context.unicodeScalars.count) else {
                throw BrowserFailure.invalidRequest
            }
            // Identity and card fills bind to the extension's structured page context (Windows
            // `validate_identity_context`), never to an arbitrary string from a direct caller.
            if let action, Self.passkeyActions.contains(action) {
                // The same four-element context, plus the browser-read top origin for a get from a cross-origin frame.
                try Self.validatePasskeyContext(request, context: context, origin: origin)
            } else if let action, action.hasSuffix("_identity_browser") || action.hasSuffix("_card_browser"), !timeoutCancel {
                try Self.validateFillContext(context, origin: origin)
            }
            guard let action, let handler = handlers[action] else { return ["ok": false, "error": "unsupported_action"] }
            if let grantBound = Self.gestureGates[action],
               let denied = gestures.check(request, origin: origin, context: context, grantBound: grantBound) {
                return denied
            }
            let interactive = Self.interactive.contains(action)
            if interactive && busy {
                return ["ok": false, "error": "busy", "message": "Finish the open LocalGateKeys prompt first."]
            }
            if interactive {
                busy = true
                ui.deadline = clock() + BrowserPromptDeadline.requestBudget
            }
            defer { if interactive { busy = false; ui.deadline = nil } }
            return try await handler(self, request, origin, context)
        } catch BrowserFailure.itemLimit(let limit) {
            return ["ok": false, "error": "item_limit", "limit": limit,
                    "message": "Your free LocalGateKeys holds \(limit) items. Upgrade to Pro for unlimited."]
        } catch BrowserFailure.sessionChanged {
            return ["ok": false, "error": "session_changed",
                    "message": "Vault/profile changed or the request expired. Click Fill again."]
        } catch {
            return ["ok": false, "error": "invalid_request", "message": "The operation could not be validated."]
        }
    }

    /// The popup's Unlock button (`unlock_browser`, Windows `_unlock_browser`): the unlock prompt a fill shows
    /// (`ui.unlock()`), nothing else; it reads no item. After the usual peer, protocol, setting, origin and context
    /// checks it replies `{"ok": true, "unlocked": true}` or `{"ok": false, "unlocked": false, "error": code}` with
    /// `user_gesture_required`, `busy` (another prompt holds the slot), `rate_limited` (`UnlockPromptBook`),
    /// `not_available` (the app came back unlocked on a session the browser is never served from) or `cancelled`.
    func unlockBrowser(_ request: [String: Any]) async -> [String: Any] {
        func refused(_ error: String) -> [String: Any] { ["ok": false, "unlocked": false, "error": error] }
        guard request["user_gesture"] as? Bool == true else { return refused("user_gesture_required") }
        if isUnlocked { return ["ok": true, "unlocked": true] }
        if busy { return refused("busy") }
        guard unlockPrompts.allowed() else { return refused("rate_limited") }
        busy = true
        ui.deadline = clock() + BrowserPromptDeadline.requestBudget
        defer { busy = false; ui.deadline = nil }
        let answered = await ui.unlock()
        if isUnlocked { return ["ok": true, "unlocked": true] }
        if answered { return refused("not_available") }
        unlockPrompts.cancelled()
        return refused("cancelled")
    }

    private static func matches(_ value: Any?, _ expected: Int) -> Bool {
        guard let value, !(value is Bool) else { return false }
        if let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() { return false }
        if let number = value as? Int64 { return number == Int64(expected) }
        if let number = value as? Int { return number == expected }
        return false
    }

    /// The page URL matched against a login's URL rows: the request's `url` when it belongs to the origin, else the
    /// origin itself. Anything else is `invalid_request`.
    static func pageURL(_ request: [String: Any], origin: String) throws -> String {
        guard let raw = request["url"], !(raw is NSNull) else { return origin }
        guard let url = raw as? String, !url.isEmpty, url.count <= 4096,
              (try? Origin.originOf(url)) == origin, let normal = try? Origin.normalizeURL(url) else {
            throw BrowserFailure.invalidRequest
        }
        return normal
    }

    /// `browser.sock`'s handler: each request hops to the main actor. Interactive requests finish within the host's
    /// 120 s reply timeout.
    nonisolated static func socketHandler(_ broker: @escaping @MainActor @Sendable () -> MacBrowserBroker?) -> MacBrowserSocket.Handler {
        { request, peer in
            let box = RequestBox(request)
            let reply = MainActorBridge.run(timeout: 115) { () -> [String: JSONValue]? in
                guard let broker = broker() else { return nil }
                let answer = await broker.dispatch(box.value, peer: peer)
                return answer.compactMapValues(JSONValue.init(any:))
            }
            guard let reply else { return ["ok": false, "error": "timeout"] }
            return reply.mapValues(\.anyValue)
        }
    }
}

/// A decoded request carried to the main actor (JSON values only).
private final class RequestBox: @unchecked Sendable {
    let value: [String: Any]
    init(_ value: [String: Any]) { self.value = value }
}

/// The broker's view of `MacLockModel`: items of the unlocked real vault, never the second session's.
@MainActor
final class MacLockBrowserVault: BrowserVault {
    private let lock: () -> MacLockModel?
    private let activeProfile: () -> ProfileRecord?

    init(lock: @escaping () -> MacLockModel?, profile: @escaping () -> ProfileRecord? = { nil }) {
        self.lock = lock
        activeProfile = profile
    }

    var generation: Int { lock()?.sessionGeneration ?? 0 }

    var isUnlocked: Bool {
        guard let lock = lock() else { return false }
        return lock.state == .unlocked && !lock.isSecondSession
    }

    func snapshot() -> (items: [VaultItem], hidden: Set<String>)? {
        guard let lock = lock(), lock.state == .unlocked, !lock.isSecondSession, let store = lock.store,
              let snapshot = try? store.load() else { return nil }
        return (VaultItem.items(from: snapshot), MacAccess.leftOutOfUse(snapshot))
    }

    var profile: (name: String, color: String) {
        let record = activeProfile() ?? ProfileRegistry.shared()?.active()
        return (record?.name ?? String(localized: "Personal"), record?.color ?? ProfileRegistry.colors[0])
    }

    func storeSnapshot() -> StoreSnapshot? {
        guard let lock = lock(), lock.state == .unlocked, !lock.isSecondSession, let store = lock.store else { return nil }
        return try? store.load()
    }

    /// The editor's path: one commit to `MacLockModel.store` (which republishes AutoFill and the Safari index), and
    /// one content-free activity event.
    func commit(_ snapshot: StoreSnapshot, changed: String, created: Bool) throws {
        guard let lock = lock(), lock.state == .unlocked, !lock.isSecondSession, let store = lock.store else {
            throw BrowserFailure.sessionChanged
        }
        try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records, meta: snapshot.meta,
                                     sync: snapshot.sync))
        lock.activity.record(created ? .itemCreate : .itemUpdate, itemID: changed)
    }

    func commitDiscard(_ snapshot: StoreSnapshot, removed: String) throws {
        guard let lock = lock(), lock.state == .unlocked, !lock.isSecondSession, let store = lock.store else {
            throw BrowserFailure.sessionChanged
        }
        try store.commit(StoreChange(baseRevision: snapshot.revision, records: snapshot.records, meta: snapshot.meta,
                                     sync: snapshot.sync))
        lock.activity.record(.itemDelete, itemID: removed)
    }

    var isPro: Bool { lock()?.historyIsPro() ?? false }

    /// `SafariSites.pairID` under the device-only Safari index key, so Safari and the other browsers agree.
    func pairID(origin: String, saved: String) -> String? {
        guard let key = try? MacAppEnvironment.safariKeychain.read(.safariIndexKey), key.count == SafariKeys.length else { return nil }
        return SafariSites.pairID(indexKey: key, origin: origin, saved: saved)
    }
}
