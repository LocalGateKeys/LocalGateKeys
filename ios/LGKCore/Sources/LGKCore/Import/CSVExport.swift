import Foundation

/// Writes logins in the Apple Passwords CSV layout (the format `CSVLogins` reads back).
public enum CSVExport {
    public static let header = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]

    /// RFC 4180: a field holding a comma, quote, CR or LF is quoted, quotes doubled; CRLF after every row.
    /// `titles[i]` is the title of `logins[i]` (missing titles are empty).
    public static func appleCSV(logins: [LoginFields], titles: [String]) -> String {
        var out = row(header)
        for (i, l) in logins.enumerated() {
            out += row([inert(i < titles.count ? titles[i] : ""), inert(l.url), l.username, l.password, inert(l.notes),
                        l.otpauth ?? ""])
        }
        return out
    }

    /// A free-text cell (title, URL, notes) that starts with `=`, `+`, `-`, `@`, tab or CR gets a leading `'`, so a
    /// spreadsheet shows it as text instead of running it as a formula (as the Android export does). The username and
    /// password stay exact: they must sign in as they are after an import (a phone-number username starts with `+`, a
    /// generated password often with a symbol), and the OTPAuth cell always starts with `otpauth://`.
    static func inert(_ s: String) -> String {
        guard let first = s.unicodeScalars.first, "=+-@\t\r".unicodeScalars.contains(first) else { return s }
        return "'" + s
    }

    private static func row(_ fields: [String]) -> String {
        fields.map(field).joined(separator: ",") + "\r\n"
    }

    private static func field(_ s: String) -> String {
        let needsQuotes = s.unicodeScalars.contains { $0 == "," || $0 == "\"" || $0 == "\r" || $0 == "\n" }
        guard needsQuotes else { return s }
        return "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }
}
