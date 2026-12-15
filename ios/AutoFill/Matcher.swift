import Foundation
import AuthenticationServices
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// A web login the extension can fill.
struct AutoFillLogin: Equatable, Sendable {
    let id: String
    let title: String
    let username: String
    let password: String
    /// `totp` of the record, when it has a secret.
    let totp: TOTPSpec?
    /// The record's saved origin (`scope.origin`, as stored), when it has one: the Safari "just filled" marker is
    /// written for it (`SafariFillMarker`), also for a QuickType fill, which names no page.
    var origin: String? = nil
    /// 2FA lock (spec 2026-12-02): the 2FA secret is sealed. AutoFill never holds the unlocked 2FA key (it is not
    /// shared across processes), so such a login has no code here (`totp` nil) and AutoFill says the codes are locked.
    var totpLocked = false

    /// What AutoFill shows instead of a code for a login whose 2FA secret is locked.
    static let totpLockedMessage = String(localized: "twofa.lock.autofill",
                                          defaultValue: "2FA codes are locked. Open LocalGateKeys, unlock them and copy the code there.")

    struct TOTPSpec: Equatable, Sendable {
        let secret: String, algorithm: String, digits: Int, period: Int
    }
}

/// The service identifier a record request (a QuickType password or one-time-code identity) carries, read on the
/// delivering thread. Nil in a request when the identity has none.
struct RequestService: Equatable, Sendable {
    let identifier: String
    let isDomain: Bool

    init(identifier: String, isDomain: Bool) { self.identifier = identifier; self.isDomain = isDomain }
    init(_ id: ASCredentialServiceIdentifier) { self.init(identifier: id.identifier, isDomain: id.type == .domain) }

    /// The page URL the matcher checks (`AutoFillMatcher.candidateURL`).
    var candidateURL: String { AutoFillMatcher.candidateURL(identifier, isDomain: isDomain) }
}

/// Matches AutoFill service identifiers against the vault with the desktop's rules (`URLMatcher`, a port
/// of `localvault.origin`): exact origin first, then the `scope.urls` modes, then most recently updated.
struct AutoFillMatcher: Sendable {
    let matcher: URLMatcher

    /// The desktop's Public Suffix List snapshot, bundled from `src/localvault/assets/` by project.yml.
    /// Missing or truncated: `base_domain` matches the exact host only, as on the desktop.
    static func bundled(_ bundle: Bundle = .main) -> AutoFillMatcher {
        let rules = bundle.url(forResource: "public_suffix_list", withExtension: "dat")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
            .flatMap(PublicSuffixRules.load(listText:))
        return AutoFillMatcher(matcher: URLMatcher(rules: rules))
    }

    /// The candidate page URL for one service identifier. A `.domain` identifier (a native app's
    /// associated domain) is the HTTPS origin of that host.
    static func candidateURL(_ identifier: String, isDomain: Bool) -> String {
        isDomain ? "https://" + identifier + "/" : identifier
    }

    static func candidateURLs(_ ids: [ASCredentialServiceIdentifier]) -> [String] {
        ids.map { candidateURL($0.identifier, isDomain: $0.type == .domain) }
    }

    /// Live web logins of a snapshot: not deleted, entry namespace, decodable.
    static func logins(_ snapshot: StoreSnapshot) -> [(record: [String: JSONValue], login: AutoFillLogin)] {
        let records = snapshot.itemRecords   // never a collection state
        return records.keys.sorted(by: Scalars.less).compactMap { id in
            if snapshot.meta[id]?.deleted == true { return nil }
            guard case .object(let w)? = records[id], case .string(let ns)? = w["ns"],
                  Scalars.equal(ns, Namespace.entry.rawValue), case .object(let r)? = w["record"],
                  case .string(let kind)? = r["kind"], Scalars.equal(kind, "web") else { return nil }
            return (r, login(id: id, record: r))
        }
    }

    static func login(id: String, record r: [String: JSONValue]) -> AutoFillLogin {
        func str(_ k: String) -> String { if case .string(let s)? = r[k] { return s }; return "" }
        var totp: AutoFillLogin.TOTPSpec?
        var totpLocked = false
        if case .object(let t)? = r["totp"], TOTPLock.isSealed(t) {
            totpLocked = true
        } else if case .object(let t)? = r["totp"], case .string(let secret)? = t["secret"] {
            func int(_ k: String, _ d: Int) -> Int { if case .int(let n)? = t[k] { return Int(n) }; return d }
            var alg = "SHA1"
            if case .string(let a)? = t["algorithm"] { alg = a }
            totp = .init(secret: secret, algorithm: alg, digits: int("digits", 6), period: int("period", 30))
        }
        var title = str("title")
        if title.isEmpty { title = str("label") }
        var origin: String?
        if case .object(let scope)? = r["scope"], case .string(let o)? = scope["origin"], !o.isEmpty { origin = o }
        if title.isEmpty, let origin { title = origin }
        return AutoFillLogin(id: id, title: title, username: str("username"), password: str("password"), totp: totp,
                             origin: origin, totpLocked: totpLocked)
    }

    /// The page URLs a login may be offered on, as the desktop broker does before matching: only those whose
    /// origin `Origin.canonicalize` accepts (HTTPS, or plain HTTP on loopback). A plain-HTTP page (anyone on
    /// the same Wi-Fi can serve one) must not be offered an HTTPS login whose `host`/`base_domain` row
    /// ignores the scheme (audit 2026-10-24 M-4).
    static func secureURLs(_ urls: [String]) -> [String] {
        urls.filter { url in
            guard let origin = try? Origin.originOf(url) else { return false }
            return (try? Origin.canonicalize(origin)) != nil
        }
    }

    /// Matching logins, best first. Insecure page URLs are dropped first (`secureURLs`).
    func matches(_ snapshot: StoreSnapshot, urls: [String]) -> [AutoFillLogin] {
        let pages = Self.secureURLs(urls)
        guard !pages.isEmpty else { return [] }
        let all = Self.logins(snapshot)
        return matcher.candidates(all.map(\.record), urls: pages).map { all[$0].login }
    }

    /// For the trace: why an id is not a fillable login (absent, deleted, other namespace or kind). Never content.
    static func traceKind(id: String, in snapshot: StoreSnapshot) -> TraceMessage {
        guard let key = snapshot.records.keys.first(where: { Scalars.equal($0, id) }) else {
            return "present=false records=\(snapshot.records.count)"
        }
        let deleted = snapshot.meta[key]?.deleted == true
        var nsIsEntry = false, kindIsWeb = false, hasRecord = false
        if case .object(let w)? = snapshot.records[key] {
            if case .string(let ns)? = w["ns"] { nsIsEntry = Scalars.equal(ns, Namespace.entry.rawValue) }
            if case .object(let r)? = w["record"] {
                hasRecord = true
                if case .string(let k)? = r["kind"] { kindIsWeb = Scalars.equal(k, "web") }
            }
        }
        return "present=true deleted=\(deleted) nsIsEntry=\(nsIsEntry) hasRecord=\(hasRecord) kindIsWeb=\(kindIsWeb)"
    }

    /// The login an identity names (its record identifier is the item id), if it is still live.
    func login(id: String, in snapshot: StoreSnapshot) -> AutoFillLogin? {
        entry(id: id, in: snapshot)?.login
    }

    /// The live login an identity names, with its record.
    func entry(id: String, in snapshot: StoreSnapshot) -> (record: [String: JSONValue], login: AutoFillLogin)? {
        Self.logins(snapshot).first { Scalars.equal($0.login.id, id) }
    }

    /// Whether a record request (QuickType) for `service` may fill the login `record`. True only when all hold:
    /// the request carries a non-empty service identifier; its page passes `secureURLs`; the list path's matcher
    /// matches the page under the record's own rows and match modes; and the page's host is one of the domains
    /// `IdentityStoreSync` publishes for the record with "Include exact-site logins" set to `exactSites`. A missing
    /// identifier, one that does not parse, or one that is not the login's site is refused.
    func recordRequestAllows(_ record: [String: JSONValue], service: RequestService?, exactSites: Bool) -> Bool {
        guard let service, !service.identifier.isEmpty else { return false }
        let page = service.candidateURL
        guard !Self.secureURLs([page]).isEmpty, !matcher.candidates([record], urls: [page]).isEmpty,
              let host = try? URLMatcher.hostOf(page) else { return false }
        return URLMatcher.entryURLs(record).contains { row in
            IdentityStoreSync.quickTypeDomains(row, matcher: matcher, exactSites: exactSites)
                .contains { Scalars.equal($0, host) }
        }
    }
}
