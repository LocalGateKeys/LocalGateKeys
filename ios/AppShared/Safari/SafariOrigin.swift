import Foundation
import LGKCore

/// The Safari extension's origin rule on the app side: the same as `canonicalOrigin` in
/// `browser-extension/background-safari.js`, which follows WHATWG URL parsing. An origin is `https://` with any
/// host, or `http://` only on `localhost`, a `*.localhost` name, `127.0.0.1` or `[::1]`; no user info, query,
/// fragment or path other than "/"; no host ending in a dot. The canonical form is `scheme://host[:port]`: host
/// lower-cased, IPv6 loopback as `[::1]`, the scheme's default port left out, no trailing slash.
///
/// This parser accepts only what it reads exactly as a browser does: hosts of ASCII letters, digits, hyphens and
/// dots (a host whose last label is a number only as a canonical dotted IPv4 address), and of bracketed IPv6 hosts
/// only the loopback address. Anything else is refused, never folded onto another origin. The result is also
/// checked against the vault's own canonical form (`Origin.canonicalize`), so it names logins the same way.
public enum SafariOrigin {
    static let maxOriginLength = 2048
    static let maxPageLength = 4096

    /// The canonical form of `raw`, which must be an origin (nothing after the host and port but an optional "/");
    /// nil for anything else.
    public static func canonical(_ raw: String) -> String? {
        guard raw.utf8.count <= maxOriginLength, let parts = split(raw),
              parts.rest.isEmpty || parts.rest == ["/"], !parts.authority.contains("@") else { return nil }
        return origin(scheme: parts.scheme, hostPort: parts.authority)
    }

    /// The origin of a page URL, as the page's `location.origin` (user info, path, query and fragment dropped),
    /// canonical as `canonical`; nil when the page's origin is not one the extension saves for.
    public static func ofPage(_ url: String) -> String? {
        guard url.utf8.count <= maxPageLength, let parts = split(url) else { return nil }
        let hostPort = parts.authority.lastIndex(of: "@").map { Array(parts.authority[($0 + 1)...]) } ?? parts.authority
        return origin(scheme: parts.scheme, hostPort: hostPort)
    }

    /// `scheme://authority` and what follows it. The scheme and authority must be printable ASCII with no backslash
    /// (a browser reads a backslash as "/" and drops tabs and line breaks, so such input could name another host).
    private static func split(_ raw: String) -> (scheme: String, authority: [Unicode.Scalar], rest: [Unicode.Scalar])? {
        let s = Array(raw.unicodeScalars)
        guard let colon = s.firstIndex(of: ":"), colon > 0 else { return nil }
        let scheme = String(String.UnicodeScalarView(s[..<colon].map(lowered)))
        guard scheme == "https" || scheme == "http",
              s.count >= colon + 3, s[colon + 1] == "/", s[colon + 2] == "/" else { return nil }
        let start = colon + 3
        let end = s[start...].firstIndex { $0 == "/" || $0 == "?" || $0 == "#" } ?? s.endIndex
        let head = s[..<end]
        guard head.allSatisfy({ $0.value > 0x20 && $0.value < 0x7F && $0 != "\\" }) else { return nil }
        return (scheme, Array(s[start..<end]), Array(s[end...]))
    }

    private static func origin(scheme: String, hostPort: [Unicode.Scalar]) -> String? {
        let host: String
        var portText: ArraySlice<Unicode.Scalar> = []
        if hostPort.first == "[" {
            guard let close = hostPort.firstIndex(of: "]"),
                  isIPv6Loopback(String(String.UnicodeScalarView(hostPort[1..<close]))) else { return nil }
            host = "[::1]"
            let after = hostPort[(close + 1)...]
            if let first = after.first {
                guard first == ":" else { return nil }
                portText = after.dropFirst()
            }
        } else {
            let colon = hostPort.firstIndex(of: ":")
            guard let name = domain(Array(hostPort[..<(colon ?? hostPort.endIndex)])) else { return nil }
            host = name
            if let colon { portText = hostPort[(colon + 1)...] }
        }
        var port: Int?
        if !portText.isEmpty {
            guard portText.allSatisfy(isDigit) else { return nil }
            let digits = String(String.UnicodeScalarView(portText.drop(while: { $0 == "0" })))
            guard digits.utf8.count <= 5, let n = digits.isEmpty ? 0 : Int(digits), n <= 65535 else { return nil }
            port = n
        }
        let local = host == "localhost" || host.hasSuffix(".localhost") || host == "127.0.0.1" || host == "[::1]"
        guard scheme == "https" || (scheme == "http" && local) else { return nil }
        let defaultPort = scheme == "https" ? 443 : 80
        let out = scheme + "://" + host + (port.map { $0 == defaultPort ? "" : ":\($0)" } ?? "")
        // The vault's own canonical form must agree, or logins would be named differently.
        guard (try? Origin.canonicalize(out)) == out else { return nil }
        return out
    }

    /// A host name lower-cased: ASCII letters, digits, hyphens and dots, no empty label (so no leading or trailing
    /// dot), labels of at most 63 characters, at most 253 in all. A name whose last label is a number (all digits,
    /// or "0x" and hex digits) is an IPv4 address to a browser: accepted only in canonical dotted form.
    private static func domain(_ name: [Unicode.Scalar]) -> String? {
        guard !name.isEmpty, name.count <= 253 else { return nil }
        let lower = name.map(lowered)
        guard lower.allSatisfy({ isDigit($0) || isLetter($0) || $0 == "-" || $0 == "." }) else { return nil }
        let labels = lower.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy({ (1...63).contains($0.count) }), let last = labels.last else { return nil }
        let numeric = last.allSatisfy(isDigit)
            || (last.count >= 2 && last[last.startIndex] == "0" && last[last.startIndex + 1] == "x"
                && last.dropFirst(2).allSatisfy(isHexDigit))
        if numeric {
            guard labels.count == 4, labels.allSatisfy({ label in
                label.allSatisfy(isDigit) && label.count <= 3 && (label.count == 1 || label.first != "0")
                    && (Int(String(String.UnicodeScalarView(label))) ?? 256) <= 255
            }) else { return nil }
        }
        return String(String.UnicodeScalarView(lower))
    }

    /// Whether `text` (between the brackets) is an IPv6 address equal to ::1, written with hex groups only.
    static func isIPv6Loopback(_ text: String) -> Bool {
        guard !text.isEmpty, text.unicodeScalars.allSatisfy({ isHexDigit(lowered($0)) || $0 == ":" })
        else { return false }
        func groups(_ part: Substring) -> [UInt16]? {
            if part.isEmpty { return [] }
            var out: [UInt16] = []
            for g in part.split(separator: ":", omittingEmptySubsequences: false) {
                guard (1...4).contains(g.utf8.count), let v = UInt16(g, radix: 16) else { return nil }
                out.append(v)
            }
            return out
        }
        let all: [UInt16]
        if let r = text.range(of: "::") {
            let right = text[r.upperBound...]
            guard !right.contains("::"), let l = groups(text[..<r.lowerBound]), let rr = groups(right),
                  l.count + rr.count < 8 else { return false }
            all = l + Array(repeating: 0, count: 8 - l.count - rr.count) + rr
        } else {
            guard let g = groups(text[...]), g.count == 8 else { return false }
            all = g
        }
        return all == [0, 0, 0, 0, 0, 0, 0, 1]
    }

    private static func isDigit(_ c: Unicode.Scalar) -> Bool { c.value >= 0x30 && c.value <= 0x39 }

    /// A lower-case ASCII letter.
    private static func isLetter(_ c: Unicode.Scalar) -> Bool { c.value >= 0x61 && c.value <= 0x7A }

    /// A digit or a lower-case hex letter.
    private static func isHexDigit(_ c: Unicode.Scalar) -> Bool { isDigit(c) || (c.value >= 0x61 && c.value <= 0x66) }

    private static func lowered(_ c: Unicode.Scalar) -> Unicode.Scalar {
        c.value >= 0x41 && c.value <= 0x5A ? Unicode.Scalar(c.value + 0x20)! : c
    }
}
