import Foundation
import OSLog
import CryptoKit
import LGKCore
import AppSharedMac

// Passkeys for Chrome, Edge and Firefox (Windows `passkey_broker.py` `_passkey_create_browser`, `_passkey_get_browser`,
// `_passkey_confirm_browser`, `_passkey_discard_browser`, `passkeys.py` option parsing, and `browser_broker.py`
// `_passkey_hint_browser`). Signing and the stored item come from `PasskeyVault` (AutoFill/PasskeyFlow.swift), so a
// passkey made here is the same item the Mac AutoFill extension makes and syncs. The Mac has no system passkey
// provider, so `system_provider` is never answered. While locked every request falls back at once: a page needs no
// gesture for `navigator.credentials`, so it must not raise the unlock window.

/// The app's answer to a passkey prompt (Windows `ask_passkey`): approve (with the chosen passkey's item id for a
/// sign-in), "Use browser", or cancel.
enum BrowserPasskeyAnswer: Equatable, Sendable {
    case approve(String?)
    case browser
    case cancel
}

/// Parsed WebAuthn create options (`passkeys.CreateOptions`).
struct BrowserCreateOptions {
    let rpID: String
    let rpName: String
    let userID: Data
    let userName: String
    let userDisplayName: String
    let challenge: Data
    let excludeIDs: [Data]
    let userVerification: String
    let credProps: Bool
}

/// Parsed WebAuthn get options (`passkeys.GetOptions`).
struct BrowserGetOptions {
    let rpID: String
    let challenge: Data
    let allowIDs: [Data]
    let userVerification: String
}

/// A refusal the page sees as its code (`passkeys.PasskeyError`): `fallback`, `security_error` or `invalid_state`.
struct BrowserPasskeyError: Error, Equatable { let code: String }

/// Creates waiting for the page's confirm or discard (two-step save), keyed by the create's exact browser context.
/// A discard removes the passkey only while it is still unchanged; no report keeps it (the page may have it).
final class PasskeyPendingBook {
    static let window: TimeInterval = 15
    static let maxPending = 64

    /// `record`: the stored record as the create wrote it; a discard leaves it alone once it differs.
    struct Entry { let itemID: String; let generation: Int; let record: JSONValue?; let until: TimeInterval }
    private let clock: () -> TimeInterval
    private var entries: [(context: String, entry: Entry)] = []

    init(clock: @escaping () -> TimeInterval) { self.clock = clock }

    func add(context: String, itemID: String, generation: Int, record: JSONValue?) {
        prune()
        while entries.count >= Self.maxPending { entries.removeFirst() }
        entries.append((context, Entry(itemID: itemID, generation: generation, record: record,
                                       until: clock() + Self.window)))
    }

    /// Removes and returns the live entries of `context`.
    func take(_ context: String) -> [Entry] {
        prune()
        let taken = entries.filter { $0.context == context }.map(\.entry)
        entries.removeAll { $0.context == context }
        return taken
    }

    var count: Int { prune(); return entries.count }

    private func prune() {
        let now = clock()
        entries.removeAll { $0.entry.until <= now }
    }
}

extension MacBrowserBroker {
    static let passkeyLog = Logger(subsystem: "app.localgatekeys", category: "browser")
    static let passkeyCooldown: TimeInterval = 10
    /// The extension waits 90 s for an interactive reply; past this nothing is created or signed.
    static let passkeyDeadline: TimeInterval = 80
    static let maxUserID = 64, minChallenge = 16, maxChallenge = 1024, maxCredentialList = 64, maxCredentialID = 1023
    static let maxName = 256, maxRPID = 253
    static let es256 = -7

    func registerPasskeys() {
        register("passkey_hint_browser") { broker, _, origin, _ in broker.passkeyHint(origin) }
        register("passkey_create_browser") { try await $0.passkeyCreate($1, origin: $2, context: $3) }
        register("passkey_get_browser") { try await $0.passkeyGet($1, origin: $2, context: $3) }
        register("passkey_confirm_browser") { broker, _, _, context in broker.passkeyOutcome(context, discard: false) }
        register("passkey_discard_browser") { broker, _, _, context in broker.passkeyOutcome(context, discard: true) }
    }

    /// Python `x is True`: a JSON true, never a number.
    static func isTrue(_ value: Any?) -> Bool { value as? Bool == true && strictInt(value) == nil }

    private static func error(_ code: String) -> [String: Any] { ["ok": false, "error": code] }

    // MARK: context

    /// Windows `passkey_top_origin`: nil when absent; `invalidRequest` unless exactly a canonical origin.
    static func passkeyTopOrigin(_ request: [String: Any]) throws -> String? {
        guard let raw = request["top_origin"], !(raw is NSNull) else { return nil }
        guard let top = raw as? String, (try? Origin.canonicalize(top)) == top else { throw BrowserFailure.invalidRequest }
        return top
    }

    /// Windows `validate_passkey_context`: the four-element page context; a get from a cross-origin frame adds the
    /// top origin as a fifth element, equal to `top_origin`. Anything else is `invalidRequest`.
    static func validatePasskeyContext(_ request: [String: Any], context: String, origin: String) throws {
        guard let top = try passkeyTopOrigin(request) else {
            try validateFillContext(context, origin: origin)
            return
        }
        guard request["action"] as? String == "passkey_get_browser",
              let parsed = try? JSONSerialization.jsonObject(with: Data(context.utf8), options: [.fragmentsAllowed]),
              let array = parsed as? [Any], array.count == 5, array[4] as? String == top,
              let four = try? JSONSerialization.data(withJSONObject: Array(array[0..<4]), options: [.withoutEscapingSlashes]),
              let text = String(data: four, encoding: .utf8) else { throw BrowserFailure.invalidRequest }
        try validateFillContext(text, origin: origin)
    }

    // MARK: options (passkeys.py)

    static func b64u(_ value: Any?, maxBytes: Int) throws -> Data {
        guard let text = value as? String, let bytes = decodeBase64URL(text, maxBytes: maxBytes) else {
            throw BrowserPasskeyError(code: "fallback")
        }
        return Data(bytes)
    }

    /// `_name`: control characters and line breaks become one space, bidi controls go, at most 256 characters.
    static func passkeyName(_ value: Any?) throws -> String {
        guard let value, !(value is NSNull) else { return "" }
        guard let text = value as? String else { throw BrowserPasskeyError(code: "fallback") }
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if v == 0x200E || v == 0x200F || (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v) { continue }
            let isBreak = v <= 0x1F || (0x7F...0x9F).contains(v) || v == 0xA0 || v == 0x2028 || v == 0x2029
            scalars.append(isBreak ? " " : scalar)
        }
        let words = String(scalars).split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        return String(String.UnicodeScalarView(words.unicodeScalars.prefix(maxName)))
    }

    static func challenge(_ value: Any?) throws -> Data {
        let data = try b64u(value, maxBytes: maxChallenge)
        guard data.count >= minChallenge else { throw BrowserPasskeyError(code: "fallback") }
        return data
    }

    static func credentialList(_ value: Any?) throws -> [Data] {
        guard let value, !(value is NSNull) else { return [] }
        guard let list = value as? [Any], list.count <= maxCredentialList else { throw BrowserPasskeyError(code: "fallback") }
        var ids: [Data] = []
        for entry in list {
            guard let entry = entry as? [String: Any] else { throw BrowserPasskeyError(code: "fallback") }
            if let type = entry["type"], (type as? String) != "public-key" { continue }
            let id = try b64u(entry["id"], maxBytes: maxCredentialID)
            guard !id.isEmpty else { throw BrowserPasskeyError(code: "fallback") }
            ids.append(id)
        }
        return ids
    }

    static func userVerification(_ value: Any?) -> String {
        let text = value as? String ?? ""
        return ["required", "preferred", "discouraged"].contains(text) ? text : "preferred"
    }

    /// `validate_rp_id`: the effective rpId for `origin`, or `security_error`. The rpId is the page's host or a
    /// parent of it that is not a public suffix; IP-address origins cannot use passkeys.
    func validateRPID(origin: String, rpID: String?) throws -> String {
        guard let components = URLComponents(string: origin), var host = components.host, !host.isEmpty else {
            throw BrowserPasskeyError(code: "security_error")
        }
        host = host.lowercased()
        let lastLabel = host.split(separator: ".").last.map(String.init) ?? ""
        if host.contains(":") || host.hasPrefix("[") || (!lastLabel.isEmpty && lastLabel.allSatisfy(\.isNumber)) {
            throw BrowserPasskeyError(code: "security_error")
        }
        guard let rpID else { return host }
        guard rpID.unicodeScalars.count <= Self.maxRPID, !rpID.isEmpty,
              !rpID.contains(where: { ":/?#@[]\\ %".contains($0) || $0.isWhitespace }),
              let canonical = try? Origin.canonicalize("https://" + rpID), canonical.hasPrefix("https://") else {
            throw BrowserPasskeyError(code: "security_error")
        }
        let candidate = String(canonical.dropFirst("https://".count))
        if candidate == host { return candidate }
        guard host.hasSuffix("." + candidate) else { throw BrowserPasskeyError(code: "security_error") }
        let scalars = Array(candidate.unicodeScalars)
        guard let rules = matcher.rules, rules.publicSuffix(scalars) != scalars else {
            throw BrowserPasskeyError(code: "security_error")
        }
        return candidate
    }

    func parseCreateOptions(origin: String, _ raw: Any?) throws -> BrowserCreateOptions {
        guard let raw = raw as? [String: Any], let rp = raw["rp"] as? [String: Any] else {
            throw BrowserPasskeyError(code: "fallback")
        }
        let rpValue = rp["id"].flatMap { $0 is NSNull ? nil : $0 }
        if let rpValue, !(rpValue is String) { throw BrowserPasskeyError(code: "fallback") }
        let rpID = try validateRPID(origin: origin, rpID: rpValue as? String)
        guard let user = raw["user"] as? [String: Any] else { throw BrowserPasskeyError(code: "fallback") }
        let userID = try Self.b64u(user["id"], maxBytes: Self.maxUserID)
        guard !userID.isEmpty else { throw BrowserPasskeyError(code: "fallback") }
        guard let params = raw["pubKeyCredParams"] as? [Any], params.count <= Self.maxCredentialList else {
            throw BrowserPasskeyError(code: "fallback")
        }
        // An empty list means the WebAuthn defaults, which include ES256.
        if !params.isEmpty, !params.contains(where: {
            guard let p = $0 as? [String: Any] else { return false }
            return p["type"] as? String == "public-key" && Self.strictInt(p["alg"]) == Self.es256
        }) { throw BrowserPasskeyError(code: "fallback") }
        let selection = try Self.optionalMapping(raw["authenticatorSelection"])
        let extensions = try Self.optionalMapping(raw["extensions"])
        return BrowserCreateOptions(
            rpID: rpID, rpName: try Self.passkeyName(rp["name"]), userID: userID,
            userName: try Self.passkeyName(user["name"]), userDisplayName: try Self.passkeyName(user["displayName"]),
            challenge: try Self.challenge(raw["challenge"]), excludeIDs: try Self.credentialList(raw["excludeCredentials"]),
            userVerification: Self.userVerification(selection["userVerification"]),
            credProps: Self.isTrue(extensions["credProps"]))
    }

    func parseGetOptions(origin: String, _ raw: Any?) throws -> BrowserGetOptions {
        guard let raw = raw as? [String: Any] else { throw BrowserPasskeyError(code: "fallback") }
        let rpValue = raw["rpId"].flatMap { $0 is NSNull ? nil : $0 }
        if let rpValue, !(rpValue is String) { throw BrowserPasskeyError(code: "fallback") }
        return BrowserGetOptions(rpID: try validateRPID(origin: origin, rpID: rpValue as? String),
                                 challenge: try Self.challenge(raw["challenge"]),
                                 allowIDs: try Self.credentialList(raw["allowCredentials"]),
                                 userVerification: Self.userVerification(raw["userVerification"]))
    }

    /// `x or {}` then a mapping.
    private static func optionalMapping(_ value: Any?) throws -> [String: Any] {
        guard let value, !(value is NSNull) else { return [:] }
        if let map = value as? [String: Any] { return map }
        if let flag = value as? Bool, flag == false { return [:] }
        throw BrowserPasskeyError(code: "fallback")
    }

    /// `client_data_json`: type, challenge, origin, crossOrigin, then topOrigin (WebAuthn L3 5.8.1.1 order).
    static func clientDataJSON(_ ceremony: String, challenge: Data, origin: String, topOrigin: String? = nil) -> Data {
        func quoted(_ s: String) -> String {
            let data = try? JSONSerialization.data(withJSONObject: s, options: [.fragmentsAllowed, .withoutEscapingSlashes])
            return data.flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
        }
        var text = "{\"type\":\(quoted(ceremony)),\"challenge\":\(quoted(base64URLNoPad(Array(challenge)))),"
            + "\"origin\":\(quoted(origin)),\"crossOrigin\":\(topOrigin == nil ? "false" : "true")"
        if let topOrigin { text += ",\"topOrigin\":\(quoted(topOrigin))" }
        return Data((text + "}").utf8)
    }

    // MARK: shared bookkeeping

    /// `_passkey_ready`: passkeys on, and no cooldown for `key`.
    private func passkeyReady(_ key: String) -> Bool {
        guard passkeysEnabled() else { return false }
        let now = clock()
        passkeyCooldowns = passkeyCooldowns.filter { $0.value > now }
        return passkeyCooldowns[key] == nil
    }

    /// `_passkey_ceremony`: a prompt that ends without a credential cools `key` down.
    private func passkeyCeremony(_ key: String, _ run: (inout Bool) async throws -> [String: Any]) async throws -> [String: Any] {
        var prompted = false
        do {
            let result = try await run(&prompted)
            if prompted, result["ok"] as? Bool != true { passkeyCooldowns[key] = clock() + Self.passkeyCooldown }
            return result
        } catch {
            if prompted { passkeyCooldowns[key] = clock() + Self.passkeyCooldown }
            throw error
        }
    }

    /// `_passkey_verify`: false (no UV flag) for `discouraged`, true once verified, nil when refused or cancelled.
    private func passkeyVerify(rpID: String, userVerification: String) async -> Bool? {
        if userVerification == "discouraged" { return false }
        let reason = String(localized: "browser.passkey.verify", defaultValue: "Confirm passkey for \(rpID)")
        return await ui.verifyUser(reason: reason) ? true : nil
    }

    // MARK: actions

    /// The popup's hint: the site is in the bundled passkey directory, and whether the vault holds a passkey for the
    /// origin's registrable domain. Unlocked only (never prompts), no secrets.
    func passkeyHint(_ origin: String) -> [String: Any] {
        guard isUnlocked, let snapshot = vault.snapshot() else { return Self.error("locked") }
        guard probeAllowed(origin) else { return Self.rateLimited }
        let host = URLComponents(string: origin)?.host ?? ""
        // Travel-hidden passkeys and passkeys waiting for Pro (contract 2026-12-01 L4) are not hinted.
        let rpIDs = snapshot.items.filter { $0.kind == "passkey" && !snapshot.hidden.contains($0.id) }
            .compactMap { $0.record["payload"]?.objectValue?["relying_party_id"]?.stringValue }
        let domain = siteFeatures.registrableDomain(of: host) ?? ""
        return ["ok": true, "supported": siteFeatures.supports(host: host, feature: "passkey"),
                "has_passkey": !domain.isEmpty && siteFeatures.passkeyDomains(relyingPartyIDs: rpIDs).contains(domain)]
    }

    func passkeyCreate(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        // Registration needs a user activation in the page; without one the browser's own authenticator handles it.
        guard Self.isTrue(request["user_activation"]) else { return Self.error("fallback") }
        guard passkeyReady(origin) else { return Self.error("fallback") }
        let options: BrowserCreateOptions
        do { options = try parseCreateOptions(origin: origin, request["options"]) } catch let e as BrowserPasskeyError {
            return Self.error(e.code)
        }
        guard isUnlocked else { return Self.error("fallback") }
        let started = clock()
        return try await passkeyCeremony(origin) { prompted in
            let generation = vault.generation
            guard isUnlocked, let store = vault.storeSnapshot() else { return Self.error("fallback") }
            let existing = Set(PasskeyVault.candidates(store, rpID: options.rpID, allowed: []).map(\.credentialID))
            let excluded = options.excludeIDs.contains { existing.contains($0) }
            if !excluded, !ItemLimit.allows(.create, snapshot: store, isPro: vault.isPro) {
                return Self.itemLimit(ItemLimit.freeItems)
            }
            let profile = vault.profile
            let account = options.userName.isEmpty ? (options.rpName.isEmpty ? options.rpID : options.rpName) : options.userName
            prompted = true
            let answer = await ui.passkey(
                title: String(localized: "browser.passkey.createTitle", defaultValue: "Save a passkey?"),
                message: String(localized: "browser.passkey.createMessage",
                                defaultValue: "Profile: \(profile.name)\nSite: \(origin)\nPasskey for: \(options.rpID)\nAccount: \(account)"),
                accounts: [])
            guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
            switch answer {
            case .browser: return Self.error("fallback")
            case .cancel: return Self.error("user_cancelled")
            case .approve: break
            }
            if excluded { return Self.error("invalid_state") }
            guard let verified = await passkeyVerify(rpID: options.rpID, userVerification: options.userVerification),
                  clock() - started <= Self.passkeyDeadline else { return Self.error("user_cancelled") }
            guard vault.generation == generation, isUnlocked, var snapshot = vault.storeSnapshot() else {
                throw BrowserFailure.sessionChanged
            }
            guard ItemLimit.allows(.create, snapshot: snapshot, isPro: vault.isPro) else {
                return Self.itemLimit(ItemLimit.freeItems)
            }
            let made = try PasskeyVault.newItem(
                rpID: options.rpID, rpName: options.rpName, userName: options.userName,
                userDisplayName: options.userDisplayName, userHandle: options.userID, now: Int64(now().timeIntervalSince1970),
                random: SystemRandomSource(), today: PasskeyVault.localToday(), userVerified: verified)
            snapshot.records[made.id] = made.wrapper
            do { try vault.commit(snapshot, changed: made.id, created: true) } catch {
                Self.passkeyLog.error("Passkey create could not be saved")
                return Self.error("user_cancelled")
            }
            // Set by the extension's service worker, never by the page: the page confirms or discards.
            if Self.isTrue(request["passkey_confirm"]) {
                passkeyPending.add(context: context, itemID: made.id, generation: generation,
                                   record: vault.storeSnapshot()?.records[made.id])
            }
            let clientData = Self.clientDataJSON("webauthn.create", challenge: options.challenge, origin: origin)
            var credential: [String: Any] = [
                "credential_id": base64URLNoPad(Array(made.credentialID)),
                "client_data_json": base64URLNoPad(Array(clientData)),
                "attestation_object": base64URLNoPad(Array(made.attestationObject)),
                "authenticator_data": base64URLNoPad(Array(made.authenticatorData)),
                "public_key_spki": base64URLNoPad(Array(made.publicKey.derRepresentation)),
                "public_key_algorithm": Self.es256,
                "transports": ["internal"],
            ]
            if options.credProps { credential["cred_props_rk"] = true }
            return ["ok": true, "passkey_protocol": Self.passkeyProtocol, "credential": credential]
        }
    }

    func passkeyGet(_ request: [String: Any], origin: String, context: String) async throws -> [String: Any] {
        // A cross-origin frame without the publickey-credentials-get permission: the browser answers.
        let topOrigin = try Self.passkeyTopOrigin(request)
        if topOrigin != nil, !Self.isTrue(request["publickey_get_allowed"]) {
            return Self.error("fallback")
        }
        // A dismissed dialog cools down only this pairing of frame and top site.
        let cooldown = topOrigin.map { "[\"\(origin)\",\"\($0)\"]" } ?? origin
        guard passkeyReady(cooldown) else { return Self.error("fallback") }
        let options: BrowserGetOptions
        do { options = try parseGetOptions(origin: origin, request["options"]) } catch let e as BrowserPasskeyError {
            return Self.error(e.code)
        }
        guard isUnlocked else { return Self.error("fallback") }
        let started = clock()
        return try await passkeyCeremony(cooldown) { prompted in
            let generation = vault.generation
            guard isUnlocked, let store = vault.storeSnapshot() else { return Self.error("fallback") }
            let hidden = vault.snapshot()?.hidden ?? []
            let candidates = PasskeyVault.candidates(store, rpID: options.rpID, allowed: options.allowIDs).filter {
                guard !hidden.contains($0.itemID) else { return false }
                // A discoverable sign-in offers only discoverable passkeys (desktop `discoverable`, default true).
                return !options.allowIDs.isEmpty || Self.discoverable(store, $0.itemID)
            }
            guard !candidates.isEmpty else { return Self.error("fallback") }
            let profile = vault.profile
            let site = topOrigin.map {
                String(localized: "browser.passkey.framedSite", defaultValue: "\(origin) (inside \($0))")
            } ?? origin
            prompted = true
            let answer = await ui.passkey(
                title: String(localized: "browser.passkey.getTitle", defaultValue: "Sign in with a passkey?"),
                message: String(localized: "browser.passkey.getMessage",
                                defaultValue: "Profile: \(profile.name)\nSite: \(site)\nPasskey for: \(options.rpID)"),
                accounts: candidates.map {
                    BrowserChoice(kind: .login, entryID: $0.itemID, label: $0.title, username: $0.userName)
                })
            guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
            if answer == .browser { return Self.error("fallback") }
            guard case .approve(let chosenID?) = answer, let chosen = candidates.first(where: { $0.itemID == chosenID }) else {
                return Self.error("user_cancelled")
            }
            // A strict passkey (or one whose access rule expired or is unknown) asks for the master password, as
            // logins, 2FA codes and card CVVs do, whatever userVerification the page asked for. That fresh master
            // password is the user verification, so no second prompt follows.
            guard let item = vault.snapshot()?.items.first(where: { $0.id == chosen.itemID }) else {
                throw BrowserFailure.sessionChanged
            }
            // Owner decision D17: a passkey is also strict when a strict website login for the same site exists
            // (`PasskeyStrict`; every login counts, also one travel mode hides or one waiting for Pro). A vault that
            // cannot be read counts as strict.
            let strict = MacAccess.requiresMasterPassword(item.record)
                || PasskeyStrict.isStrict(passkey: item.record, logins: {
                    guard let s = vault.storeSnapshot() else { throw PasskeyStrict.Unreadable() }
                    return AutoFillMatcher.logins(s).map(\.record)
                }, matcher: matcher)
            if strict {
                let choice = BrowserChoice(kind: .login, entryID: chosen.itemID, label: chosen.title,
                                           username: chosen.userName, requireMasterPassword: true)
                guard await ui.confirm(choice, origin: origin) else { return Self.error("user_cancelled") }
                guard vault.generation == generation, isUnlocked else { throw BrowserFailure.sessionChanged }
            }
            let verified: Bool?
            if strict {
                verified = options.userVerification != "discouraged"
            } else {
                verified = await passkeyVerify(rpID: options.rpID, userVerification: options.userVerification)
            }
            guard let verified, clock() - started <= Self.passkeyDeadline else { return Self.error("user_cancelled") }
            guard vault.generation == generation, isUnlocked, let current = vault.storeSnapshot() else {
                throw BrowserFailure.sessionChanged
            }
            let clientData = Self.clientDataJSON("webauthn.get", challenge: options.challenge, origin: origin, topOrigin: topOrigin)
            let assertion: PasskeyAssertion
            do {
                assertion = try PasskeyVault.assert(current, recordID: chosen.itemID, rpID: options.rpID,
                                                    clientDataHash: Data(SHA256.hash(data: clientData)), userVerified: verified)
            } catch { return Self.error("fallback") }
            return ["ok": true, "passkey_protocol": Self.passkeyProtocol, "credential": [
                "credential_id": base64URLNoPad(Array(assertion.credentialID)),
                "client_data_json": base64URLNoPad(Array(clientData)),
                "authenticator_data": base64URLNoPad(Array(assertion.authenticatorData)),
                "signature": base64URLNoPad(Array(assertion.signature)),
                "user_handle": base64URLNoPad(Array(assertion.userHandle)),
            ] as [String: Any]]
        }
    }

    private static func discoverable(_ store: StoreSnapshot, _ id: String) -> Bool {
        guard case .object(var record)? = store.records[id] else { return false }
        if case .object(let inner)? = record["record"] { record = inner }
        if case .object(let payload)? = record["payload"], case .bool(false)? = payload["discoverable"] { return false }
        return true
    }

    /// `_passkey_outcome`: only the create's own context matches. A confirm keeps the passkey; a discard removes it
    /// for good while it is still the unchanged item this create wrote (an edited one stays: `not_changed`). The same `not_found` for an unknown
    /// operation and for another page's.
    func passkeyOutcome(_ context: String, discard: Bool) -> [String: Any] {
        let taken = passkeyPending.take(context)
        guard !taken.isEmpty else { return Self.error("not_found") }
        guard discard else { return ["ok": true] }
        guard isUnlocked, var snapshot = vault.storeSnapshot() else { return Self.error("not_changed") }
        var removed: [String] = []
        for entry in taken where entry.generation == vault.generation && snapshot.records[entry.itemID] != nil
            && snapshot.records[entry.itemID] == entry.record {
            let id = entry.itemID
            snapshot.records[id] = nil
            // Synced meanwhile: a tombstone, as the editor's delete writes.
            if let meta = snapshot.meta[id], !meta.deleted, let device = snapshot.sync?.deviceID,
               let vv = try? VersionVector.bump(meta.vv, device: device) {
                snapshot.meta[id] = SyncMeta.tomb(vv: vv, deletedAt: Int64(now().timeIntervalSince1970))
            }
            removed.append(id)
        }
        guard let changed = removed.first else { return Self.error("not_changed") }
        do { try vault.commitDiscard(snapshot, removed: changed) } catch {
            Self.passkeyLog.error("Passkey discard could not be saved")
            return Self.error("not_changed")
        }
        return ["ok": true]
    }
}
