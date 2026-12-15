import Foundation
import LGKCore
import AppSharedMac

// Site checks (Windows `browser_broker.py` `_classify_site_browser`, `_new_site_username_browser`,
// `_site_logins_browser` and the probe limit): the vault's saved origins and usernames never leave the app; a page
// learns a verdict, a yes or no, or the titles and usernames of its own logins, within a per-site budget.
// `same_site` is a Safari-only action (`SafariSaveService.sameSite`); the Windows broker has none, so neither has this one.

/// The per-site budget of the username probes (Windows `_probe_allowed`): per origin and per registrable domain in a
/// 60 s window, a global cap with a reserved share for every site, and a hard ceiling.
final class ProbeBook {
    static let window: TimeInterval = 60
    static let perOrigin = 10
    static let perSite = 15
    static let total = 60
    static let reservePerSite = 3
    static let hardLimit = 240

    private let clock: () -> TimeInterval
    private var log: [(at: TimeInterval, origin: String, site: String)] = []

    init(clock: @escaping () -> TimeInterval) { self.clock = clock }

    /// Counts the request when it is within the budget.
    func allowed(origin: String, site: String) -> Bool {
        let now = clock()
        log.removeAll { now - $0.at >= Self.window }
        let sameOrigin = log.filter { $0.origin == origin }.count
        let sameSite = log.filter { $0.site == site }.count
        if sameOrigin >= Self.perOrigin || sameSite >= Self.perSite { return false }
        if log.count >= Self.hardLimit { return false }
        if log.count >= Self.total && sameSite >= Self.reservePerSite { return false }
        log.append((now, origin, site))
        return true
    }
}

extension MacBrowserBroker {
    func registerSiteChecks() {
        register("classify_site_browser") { broker, _, origin, _ in
            guard broker.isUnlocked, let items = broker.vault.snapshot() else { return ["ok": true, "locked": true] }
            return broker.siteVerdict(origin, items: items)
        }
        register("new_site_username_browser") { broker, request, origin, _ in try broker.newSiteUsername(request, origin: origin) }
        register("site_logins_browser") { broker, request, origin, _ in try broker.siteLogins(request, origin: origin) }
    }

    static let rateLimited: [String: Any] = ["ok": false, "error": "rate_limited",
                                             "message": "Too many login checks from this site. Wait a minute and try again."]

    /// One probe of `origin`'s budget; false when it is used up.
    func probeAllowed(_ origin: String) -> Bool { probes.allowed(origin: origin, site: probeSite(origin)) }

    /// The registrable domain with scheme and port (one site with many subdomains shares one budget); the origin when
    /// there is none.
    private func probeSite(_ origin: String) -> String {
        guard let parts = Self.schemeAndPort(origin), let base = try? matcher.baseDomainOf(origin), base.contains(".") else {
            return origin
        }
        return "\(parts.scheme)://\(base):\(parts.port)"
    }

    static func schemeAndPort(_ origin: String) -> (scheme: String, port: Int)? {
        guard let url = URLComponents(string: origin), let scheme = url.scheme?.lowercased() else { return nil }
        return (scheme, url.port ?? (scheme == "https" ? 443 : scheme == "http" ? 80 : -1))
    }

    /// Two different origins with the same scheme and port on one registrable domain (Windows `_same_site`).
    func sameSite(_ origin: String, _ other: String) -> Bool {
        guard origin != other, let a = Self.schemeAndPort(origin), let b = Self.schemeAndPort(other), a == b,
              let base = try? matcher.baseDomainOf(origin), base.contains("."),
              let otherBase = try? matcher.baseDomainOf(other) else { return false }
        return base == otherBase
    }

    /// Every URL row of every web login travel mode leaves visible, once each, in item id order (ties go to the first).
    func savedWebOrigins(_ snapshot: (items: [VaultItem], hidden: Set<String>)) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for item in snapshot.items.sorted(by: { $0.id < $1.id }) where item.kind == "web" && !snapshot.hidden.contains(item.id) {
            for row in URLMatcher.entryURLs(item.record) where seen.insert(row.url).inserted { out.append(row.url) }
        }
        return out
    }

    var lookalike: Lookalike { Lookalike(rules: matcher.rules) }

    /// The `classify_site_browser` reply of an unlocked vault: the verdict, and for a lookalike the imitated host
    /// and, for `other-suffix`, the opaque pair id.
    func siteVerdict(_ origin: String, items: (items: [VaultItem], hidden: Set<String>)) -> [String: Any] {
        let check = lookalike
        let verdict = check.shield(origin, saved: savedWebOrigins(items))
        var reply: [String: Any] = ["ok": true, "kind": verdict.kind, "reason": verdict.reason]
        guard verdict.kind == "lookalike" else { return reply }
        reply["matched"] = verdict.matched.flatMap { check.host($0) } ?? NSNull()
        if verdict.reason == "other-suffix", let matched = verdict.matched, let pair = vault.pairID(origin: origin, saved: matched) {
            reply["pair"] = pair
        }
        return reply
    }

    /// Ruling T4b: is the username typed on a never-seen site saved for another site? A bare yes or no.
    func newSiteUsername(_ request: [String: Any], origin: String) throws -> [String: Any] {
        guard request["user_gesture"] as? Bool == true else { return ["ok": false, "error": "user_gesture_required"] }
        guard let username = request["username"] as? String, !RecordDigest.fold(username).isEmpty,
              username.unicodeScalars.count <= 512, !username.contains("\0") else { throw BrowserFailure.invalidRequest }
        guard isUnlocked, let snapshot = vault.snapshot() else { return ["ok": true, "elsewhere": false] }
        guard probeAllowed(origin) else { return Self.rateLimited }
        guard lookalike.shield(origin, saved: savedWebOrigins(snapshot)).kind == "unknown" else {
            return ["ok": true, "elsewhere": false]
        }
        let wanted = Array(RecordDigest.fold(username).utf8)
        var found = false
        for item in snapshot.items where item.kind == "web" && !snapshot.hidden.contains(item.id) {
            if Array(RecordDigest.fold(item.username).utf8) == wanted { found = true }
        }
        return ["ok": true, "elsewhere": found]
    }

    /// The popup's list for the tab's top-frame origin: titles and usernames, at most 20, fill-never left out.
    func siteLogins(_ request: [String: Any], origin: String) throws -> [String: Any] {
        guard isUnlocked else { return ["ok": false, "error": "locked"] }
        guard probeAllowed(origin) else { return Self.rateLimited }
        let pageURL = try Self.pageURL(request, origin: origin)
        guard let snapshot = vault.snapshot() else { return ["ok": false, "error": "locked"] }
        let rows = loginChoices(pageURL: pageURL, items: snapshot.items, hidden: snapshot.hidden).prefix(20).map {
            ["entry_id": $0.entryID, "title": String($0.label.prefix(256)), "username": String($0.username.prefix(512))]
        }
        return ["ok": true, "logins": Array(rows)]
    }
}
