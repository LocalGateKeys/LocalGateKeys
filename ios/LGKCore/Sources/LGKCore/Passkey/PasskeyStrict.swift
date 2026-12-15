import Foundation

/// Whether a passkey sign-in must ask for the master password (desktop `PasskeyBroker._passkey_strict` and
/// `_strict_login_for_rp`, owner decision D17). Every doubt counts as strict.
public enum PasskeyStrict {
    /// The relying party or the vault's logins could not be read. Callers treat it as strict.
    public struct Unreadable: Error, Equatable { public init() {} }

    /// Strict when the passkey's own `policy.require_master_password` is anything but `false`
    /// (`AccessRules.requiresMasterPassword`), or when a website login for the same site is strict by that rule
    /// (`strictLogin(forRP:logins:matcher:)`). `record` is the passkey item's record; `logins` returns the records of
    /// every web login of the vault, also those waiting for Pro or hidden by travel mode. When `logins` throws, or the
    /// relying party is missing or empty, the passkey is strict.
    public static func isStrict(passkey record: [String: JSONValue], logins: () throws -> [[String: JSONValue]],
                                matcher: URLMatcher) -> Bool {
        if AccessRules.requiresMasterPassword(record) { return true }
        do { return try strictLogin(forRP: relyingParty(record), logins: try logins(), matcher: matcher) }
        catch { return true }
    }

    /// The passkey record's relying party (`payload.relying_party_id`) as stored; nil when absent or not text.
    public static func relyingParty(_ record: [String: JSONValue]) -> String? {
        guard case .object(let p)? = record["payload"], case .string(let rp)? = p["relying_party_id"] else { return nil }
        return rp
    }

    /// Whether a strict website login belongs to relying party `rpID`. The relying party is trimmed, lower-cased and
    /// loses trailing dots; nil or empty after that throws `Unreadable`. A web login belongs to the site when one of
    /// its URL rows matches by either rule the apps already use:
    /// - fill: the row matches `https://<rp>` under its own match mode (`URLMatcher.matchRank`; a row that does not
    ///   parse matches nothing here);
    /// - passkey to login: the row's host is `rp` or a subdomain of it within one registrable domain
    ///   (`AgentText.rpCovers`, WebAuthn's scope).
    /// It is strict when its own `policy.require_master_password` is anything but `false`.
    public static func strictLogin(forRP rpID: String?, logins: [[String: JSONValue]], matcher: URLMatcher) throws -> Bool {
        guard let rpID else { throw Unreadable() }
        var scalars = Array(Normalise.pyStrip(rpID).lowercased().unicodeScalars)
        while scalars.last == "." { scalars.removeLast() }
        let rp = String(String.UnicodeScalarView(scalars))
        guard !rp.isEmpty else { throw Unreadable() }
        let page = "https://" + rp
        for login in logins {
            guard case .string(let kind)? = login["kind"], Scalars.equal(kind, "web") else { continue }
            guard URLMatcher.entryURLs(login).contains(where: { belongs($0, rp: rp, page: page, matcher: matcher) }) else {
                continue
            }
            if AccessRules.requiresMasterPassword(login) { return true }
        }
        return false
    }

    static func belongs(_ row: URLRow, rp: String, page: String, matcher: URLMatcher) -> Bool {
        if matcher.matchRank([row], candidate: page) != nil { return true }
        guard let host = AgentText.siteHost(row.url),
              let domain = AgentText.registrableDomain(host, matcher: matcher) else { return false }
        return AgentText.rpCovers(rp, host: host, domain: domain, matcher: matcher)
    }
}
